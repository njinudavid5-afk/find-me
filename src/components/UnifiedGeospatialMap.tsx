import React, {useEffect, useMemo, useRef, useState} from 'react';
import L from 'leaflet';
import 'leaflet/dist/leaflet.css';
import {
  AlertCircle,
  ArrowUpRight,
  Camera,
  CloudSun,
  Copy,
  Crosshair,
  Eye,
  EyeOff,
  Filter,
  Globe,
  MapPin,
  Plane,
  Radio,
  Satellite,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  StopCircle,
  Users,
  Wifi,
} from 'lucide-react';
import type {GeoSourceKind, PinnedObservable, UnifiedLocationEvent} from '../types/osint';

export interface UnifiedMapMarker {
  id: string;
  title: string;
  subtitle: string;
  source: GeoSourceKind;
  provider: string;
  lat: number;
  lng: number;
  accuracyMeters?: number | null;
  altitudeMeters?: number | null;
  headingDeg?: number | null;
  speedMps?: number | null;
  timestamp: string;
  verificationStatus: 'verified' | 'unverified' | 'approximate';
  freshnessStatus?: 'current' | 'stale' | 'historical' | 'expired';
  consentStatus?: 'authorized' | 'public_sensor' | 'revoked' | 'pending';
  metadata?: Record<string, unknown>;
  historyTrail?: Array<[number, number]>;
}

export interface UnifiedGeospatialMapProps {
  markers?: UnifiedMapMarker[];
  zoom?: number;
  center?: [number, number];
  heightClass?: string;
  isDark?: boolean;
  caption?: string;
  showLiveGpsController?: boolean;
  authSession?: {
    token: string;
    transportKeyBase64: string;
    handle: string;
  } | null;
  onSelectMarker?: (marker: UnifiedMapMarker) => void;
  onPinObservable?: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  onLiveGpsChange?: (
    coords: {lat: number; lng: number; accuracy?: number; updatedAt: string} | null
  ) => void;
  externalGpsActive?: boolean;
  onGpsActiveChange?: (active: boolean) => void;
  pinnedValues?: Set<string>;
  defaultTileMode?: TileLayerMode;
  focusRequest?: {
    lat: number;
    lng: number;
    zoom: number;
    tileMode?: TileLayerMode;
    markerId?: string;
    nonce: number;
  } | null;
  compact?: boolean;
}

type TileLayerMode = 'osm' | 'satellite' | 'dark' | 'topo';

const SATELLITE_LABELS_URL =
  'https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{z}/{y}/{x}';

const TILE_CONFIG: Record<
  TileLayerMode,
  {
    name: string;
    url: string;
    attribution: string;
    maxZoom: number;
    maxNativeZoom: number;
    className?: string;
  }
> = {
  osm: {
    name: 'OpenStreetMap (Free / Open-Source)',
    url: 'https://tile.openstreetmap.org/{z}/{x}/{y}.png',
    attribution:
      '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a> contributors (ODbL)',
    maxZoom: 20,
    maxNativeZoom: 19,
  },
  satellite: {
    name: 'Satellite (Esri World Imagery)',
    url: 'https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}',
    attribution:
      'Tiles &copy; Esri &mdash; Source: Esri, Maxar, Earthstar Geographics, USDA, USGS, and the GIS User Community',
    maxZoom: 20,
    maxNativeZoom: 18,
  },
  dark: {
    name: 'OSM Dark (OpenStreetMap)',
    url: 'https://tile.openstreetmap.org/{z}/{x}/{y}.png',
    attribution:
      '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a> contributors (ODbL)',
    maxZoom: 20,
    maxNativeZoom: 19,
    className: 'findme-dark-osm-tiles',
  },
  topo: {
    name: 'Topographic (OpenTopoMap)',
    url: 'https://{s}.tile.opentopomap.org/{z}/{x}/{y}.png',
    attribution:
      'Map data: &copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a>, SRTM | Style: &copy; <a href="https://opentopomap.org" target="_blank" rel="noopener noreferrer">OpenTopoMap</a> (CC-BY-SA)',
    maxZoom: 19,
    maxNativeZoom: 17,
  },
};

const SOURCE_META: Record<
  GeoSourceKind,
  {label: string; bg: string; border: string; text: string; glyph: string}
> = {
  ip_approximate: {
    label: 'IP Geolocation',
    bg: '#4f46e5',
    border: '#818cf8',
    text: '#eef2ff',
    glyph: 'IP',
  },
  device_gps: {
    label: 'Authorized GPS',
    bg: '#059669',
    border: '#10b981',
    text: '#ecfdf5',
    glyph: 'GPS',
  },
  user_share: {
    label: 'Shared GPS',
    bg: '#047857',
    border: '#34d399',
    text: '#ecfdf5',
    glyph: 'USR',
  },
  social_import: {
    label: 'Social Location',
    bg: '#d97706',
    border: '#fbbf24',
    text: '#fffbeb',
    glyph: 'SOC',
  },
  exif_metadata: {
    label: 'EXIF Photo GPS',
    bg: '#0d9488',
    border: '#2dd4bf',
    text: '#f0fdfa',
    glyph: 'EXF',
  },
  earthquake_usgs: {
    label: 'USGS Seismic',
    bg: '#ea580c',
    border: '#f97316',
    text: '#fff7ed',
    glyph: 'EQ',
  },
  hazard_eonet: {
    label: 'NASA EONET',
    bg: '#b91c1c',
    border: '#ef4444',
    text: '#fef2f2',
    glyph: 'HZ',
  },
  weather_noaa: {
    label: 'NOAA Alerts',
    bg: '#0891b2',
    border: '#06b6d4',
    text: '#ecfeff',
    glyph: 'WX',
  },
  weather_meteo: {
    label: 'Open-Meteo',
    bg: '#2563eb',
    border: '#60a5fa',
    text: '#eff6ff',
    glyph: 'MET',
  },
  aviation_adsb: {
    label: 'Aircraft ADS-B',
    bg: '#0284c7',
    border: '#38bdf8',
    text: '#f0f9ff',
    glyph: 'AIR',
  },
  camera_public: {
    label: 'Public CCTV',
    bg: '#dc2626',
    border: '#f87171',
    text: '#fef2f2',
    glyph: 'CAM',
  },
  satellite_pass: {
    label: 'SGP4 Satellite',
    bg: '#7c3aed',
    border: '#a78bfa',
    text: '#f5f3ff',
    glyph: 'SAT',
  },
  visual_geo: {
    label: 'Visual Geo Match',
    bg: '#0f766e',
    border: '#2dd4bf',
    text: '#f0fdfa',
    glyph: 'GEO',
  },
};

function escapeHtml(raw: unknown): string {
  const str = typeof raw === 'string' ? raw : raw == null ? '' : String(raw);
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sanitizeHttpUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? parsed.toString() : null;
  } catch {
    return null;
  }
}

function formatFreshness(timestampStr: string): string {
  const diff = Date.now() - Date.parse(timestampStr);
  if (Number.isNaN(diff) || diff < 0) return 'Just now';
  const sec = Math.floor(diff / 1000);
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr}h ago`;
  return `${Math.floor(hr / 24)}d ago`;
}

function formatUtcTimestamp(timestampStr: string): string {
  const ms = Date.parse(timestampStr);
  if (Number.isNaN(ms)) return 'Unknown';
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export const UnifiedGeospatialMap: React.FC<UnifiedGeospatialMapProps> = ({
  markers = [],
  zoom = 12,
  center,
  heightClass = 'h-[440px]',
  isDark = false,
  caption,
  showLiveGpsController = true,
  authSession = null,
  onSelectMarker,
  onLiveGpsChange,
  externalGpsActive,
  onGpsActiveChange,
  defaultTileMode,
  focusRequest,
  compact = false,
}) => {
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const leafletMapRef = useRef<L.Map | null>(null);
  const markerLayersRef = useRef<L.LayerGroup | null>(null);
  const markerByIdRef = useRef<Map<string, L.Marker>>(new Map());
  const trailLayersRef = useRef<L.LayerGroup | null>(null);
  const currentTileLayerRef = useRef<L.TileLayer | null>(null);
  const labelsTileLayerRef = useRef<L.TileLayer | null>(null);
  const tileErrorCountRef = useRef(0);
  const lastCenterKeyRef = useRef<string | null>(null);
  const lastFocusNonceRef = useRef<number | null>(null);
  const hasCenteredLiveGpsRef = useRef(false);
  const onLiveGpsChangeRef = useRef(onLiveGpsChange);
  onLiveGpsChangeRef.current = onLiveGpsChange;
  const allowAutoGps = showLiveGpsController || externalGpsActive !== undefined;

  const [activeTileMode, setActiveTileMode] = useState<TileLayerMode>(
    defaultTileMode ?? (isDark ? 'dark' : 'osm')
  );
  const [showSatelliteLabels, setShowSatelliteLabels] = useState(true);
  const [selectedMarker, setSelectedMarker] = useState<UnifiedMapMarker | null>(null);
  const [searchFilter, setSearchFilter] = useState('');
  const [copiedCoords, setCopiedCoords] = useState(false);
  const [tileLoadError, setTileLoadError] = useState<string | null>(null);
  const [manualCoordsInput, setManualCoordsInput] = useState('');
  const [manualCoordsError, setManualCoordsError] = useState<string | null>(null);

  // Layer visibility toggles covering Authorized IP Geolocation + Visual Geo + All Public Environment Layers
  const [layerVisibility, setLayerVisibility] = useState<Record<GeoSourceKind, boolean>>({
    ip_approximate: true,
    device_gps: true,
    user_share: true,
    social_import: true,
    exif_metadata: true,
    visual_geo: true,
    earthquake_usgs: true,
    hazard_eonet: true,
    weather_noaa: true,
    weather_meteo: true,
    aviation_adsb: true,
    camera_public: true,
    satellite_pass: true,
  });

  // Browser Geolocation Live Sharing State
  const [gpsActive, setGpsActive] = useState(false);
  const [gpsConsent, setGpsConsent] = useState(false);
  const [gpsPermissionStatus, setGpsPermissionStatus] = useState<string>('prompt');
  const [gpsError, setGpsError] = useState<string | null>(null);
  const [localGpsCoords, setLocalGpsCoords] = useState<{
    lat: number;
    lng: number;
    accuracy?: number;
    speed?: number;
    heading?: number;
    altitude?: number;
    updatedAt: string;
  } | null>(null);
  const [liveStreamConnected, setLiveStreamConnected] = useState(false);
  const [streamEvents, setStreamEvents] = useState<UnifiedLocationEvent[]>([]);

  const onGpsActiveChangeRef = useRef(onGpsActiveChange);
  onGpsActiveChangeRef.current = onGpsActiveChange;

  useEffect(() => {
    if (externalGpsActive !== undefined) {
      if (externalGpsActive) {
        setGpsConsent(true);
      }
      setGpsActive(externalGpsActive);
    }
  }, [externalGpsActive]);

  useEffect(() => {
    onGpsActiveChangeRef.current?.(gpsActive);
  }, [gpsActive]);

  useEffect(() => {
    if (!allowAutoGps) return;
    if ('permissions' in navigator && navigator.permissions.query) {
      navigator.permissions
        .query({name: 'geolocation'})
        .then((status) => {
          setGpsPermissionStatus(status.state);
          if (status.state === 'granted') {
            setGpsConsent(true);
            setGpsActive(true);
          }
          status.onchange = () => {
            setGpsPermissionStatus(status.state);
            if (status.state === 'granted') {
              setGpsConsent(true);
              setGpsActive(true);
            } else if (status.state === 'denied') {
              setGpsActive(false);
            }
          };
        })
        .catch(() => {
          // non-fatal
        });
    }
  }, [allowAutoGps]);

  // SSE Live Event Ingestion Stream
  useEffect(() => {
    let sse: EventSource | null = null;
    try {
      sse = new EventSource('/api/geo/events/stream');
      sse.addEventListener('ready', () => setLiveStreamConnected(true));
      sse.addEventListener('location', (ev) => {
        try {
          const payload = JSON.parse(ev.data) as UnifiedLocationEvent;
          setStreamEvents((prev) => {
            const filtered = prev.filter((p) => p.event_id !== payload.event_id);
            return [payload, ...filtered].slice(0, 50);
          });
        } catch {
          // ignore
        }
      });
      sse.onerror = () => setLiveStreamConnected(false);
    } catch {
      // SSE unsupported or offline
    }
    return () => {
      if (sse) sse.close();
    };
  }, []);

  // Browser Geolocation Tracking Loop
  useEffect(() => {
    if (!gpsActive || !gpsConsent) return;
    if (!('geolocation' in navigator)) {
      setGpsError('Geolocation API is not supported by your browser.');
      setGpsActive(false);
      return;
    }

    setGpsError(null);
    let watchId: number | null = null;

    const onGeoSuccess = (pos: GeolocationPosition) => {
      const lat = pos.coords.latitude;
      const lng = pos.coords.longitude;
      const accuracy = pos.coords.accuracy;
      const altitude = pos.coords.altitude ?? undefined;
      const heading = pos.coords.heading ?? undefined;
      const speed = pos.coords.speed ?? undefined;
      const nowIso = new Date(pos.timestamp).toISOString();

      const liveFix = {
        lat,
        lng,
        accuracy: Math.round(accuracy),
        altitude: altitude !== undefined ? Math.round(altitude) : undefined,
        heading: heading !== undefined ? Math.round(heading) : undefined,
        speed: speed !== undefined ? Math.round(speed * 10) / 10 : undefined,
        updatedAt: nowIso,
      };
      setLocalGpsCoords(liveFix);
      onLiveGpsChangeRef.current?.({
        lat,
        lng,
        accuracy: liveFix.accuracy,
        updatedAt: nowIso,
      });

      if (!hasCenteredLiveGpsRef.current && leafletMapRef.current) {
        hasCenteredLiveGpsRef.current = true;
        leafletMapRef.current.setView([lat, lng], Math.max(leafletMapRef.current.getZoom(), 13), {
          animate: true,
        });
      }

      void fetch('/api/geo/events', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(authSession ? {Authorization: `Bearer ${authSession.token}`} : {}),
        },
        body: JSON.stringify({
          device_id: `browser-device-${authSession?.handle || 'operator'}`,
          entity_id: `operator-${authSession?.handle || 'primary'}`,
          device_name: `${authSession?.handle || 'Operator'} Device`,
          source: 'device_gps',
          source_provider: 'W3C Browser Geolocation (Authorized)',
          latitude: lat,
          longitude: lng,
          accuracy_meters: Math.round(accuracy),
          altitude_meters: altitude,
          heading_deg: heading,
          speed_mps: speed,
          source_timestamp: nowIso,
          verification_status: 'verified',
          consent_status: 'authorized',
          consentGranted: true,
          metadata: {
            user_handle: authSession?.handle || 'Operator',
          },
        }),
      }).catch(() => {
        // retry on next tick
      });
    };

    const onGeoError = (err: GeolocationPositionError) => {
      let msg = 'Failed to acquire device GPS coordinates.';
      if (err.code === err.PERMISSION_DENIED) {
        msg = 'Location permission was denied in your browser.';
        setGpsActive(false);
      } else if (err.code === err.POSITION_UNAVAILABLE) {
        msg = 'GPS signal unavailable. Ensure location services are active.';
      } else if (err.code === err.TIMEOUT) {
        msg = 'Location request timed out. Retrying high-accuracy fix...';
      }
      setGpsError(msg);
    };

    try {
      watchId = navigator.geolocation.watchPosition(onGeoSuccess, onGeoError, {
        enableHighAccuracy: true,
        timeout: 12000,
        maximumAge: 0,
      });
    } catch (e) {
      setGpsError(e instanceof Error ? e.message : 'Could not initialize geolocation.');
      setGpsActive(false);
    }

    return () => {
      if (watchId !== null) {
        navigator.geolocation.clearWatch(watchId);
      }
      hasCenteredLiveGpsRef.current = false;
    };
  }, [gpsActive, gpsConsent, authSession]);

  // Combine parent markers, stream events, and live local GPS with strict ID deduplication
  const {combinedMarkers, countsBySource} = useMemo(() => {
    const rawList: UnifiedMapMarker[] = [...markers];

    if (gpsActive && localGpsCoords) {
      rawList.unshift({
        id: `local-gps-${authSession?.handle || 'self'}`,
        title: `Your Device (Authorized GPS)`,
        subtitle: `Accuracy: ±${localGpsCoords.accuracy ?? 10}m · Speed: ${localGpsCoords.speed ?? 0} m/s`,
        source: 'device_gps',
        provider: 'W3C Browser Geolocation API (Authorized)',
        lat: localGpsCoords.lat,
        lng: localGpsCoords.lng,
        accuracyMeters: localGpsCoords.accuracy,
        altitudeMeters: localGpsCoords.altitude,
        headingDeg: localGpsCoords.heading,
        speedMps: localGpsCoords.speed,
        timestamp: localGpsCoords.updatedAt,
        verificationStatus: 'verified',
        freshnessStatus: 'current',
        consentStatus: 'authorized',
      });
    }

    for (const ev of streamEvents) {
      if (!rawList.some((m) => m.id === ev.event_id)) {
        rawList.push({
          id: ev.event_id,
          title:
            typeof ev.metadata?.display_name === 'string'
              ? ev.metadata.display_name
              : typeof ev.metadata?.ip === 'string'
                ? `IP ${ev.metadata.ip}`
                : ev.entity_id,
          subtitle: `${ev.source_provider} · ${ev.verification_status.toUpperCase()}`,
          source: ev.source,
          provider: ev.source_provider,
          lat: ev.latitude,
          lng: ev.longitude,
          accuracyMeters: ev.accuracy_meters,
          altitudeMeters: ev.altitude_meters,
          headingDeg: ev.heading_deg,
          speedMps: ev.speed_mps,
          timestamp: ev.source_timestamp,
          verificationStatus: ev.verification_status,
          freshnessStatus: ev.freshness_status,
          consentStatus: ev.consent_status,
          metadata: ev.metadata,
        });
      }
    }

    // Deduplicate by marker ID to guarantee unique React keys
    const deduped: UnifiedMapMarker[] = [];
    const seenIds = new Set<string>();
    const counts: Partial<Record<GeoSourceKind, number>> = {};

    for (const m of rawList) {
      if (!m.id || seenIds.has(m.id)) continue;
      if (!Number.isFinite(m.lat) || !Number.isFinite(m.lng)) continue;
      seenIds.add(m.id);
      deduped.push(m);
      counts[m.source] = (counts[m.source] ?? 0) + 1;
    }

    const needle = searchFilter.toLowerCase().trim();
    const filtered = deduped.filter((m) => {
      if (!layerVisibility[m.source]) return false;
      if (!needle) return true;
      const ipStr = typeof m.metadata?.ip === 'string' ? m.metadata.ip.toLowerCase() : '';
      const hostStr =
        typeof m.metadata?.resolvedHost === 'string' ? m.metadata.resolvedHost.toLowerCase() : '';
      return (
        m.title.toLowerCase().includes(needle) ||
        m.subtitle.toLowerCase().includes(needle) ||
        m.provider.toLowerCase().includes(needle) ||
        m.source.toLowerCase().includes(needle) ||
        ipStr.includes(needle) ||
        hostStr.includes(needle) ||
        `${m.lat.toFixed(4)}, ${m.lng.toFixed(4)}`.includes(needle)
      );
    });

    return {combinedMarkers: filtered, countsBySource: counts};
  }, [markers, gpsActive, localGpsCoords, streamEvents, searchFilter, layerVisibility, authSession]);

  // Initialize Open-Source Leaflet Map
  useEffect(() => {
    if (!mapContainerRef.current) return;
    if (leafletMapRef.current) return;

    const initialCenter: [number, number] =
      center ||
      (combinedMarkers[0] ? [combinedMarkers[0].lat, combinedMarkers[0].lng] : [20.0, 0.0]);
    const initialZoom = center || combinedMarkers[0] ? zoom : 2;

    const containerEl = mapContainerRef.current;
    const map = L.map(containerEl, {
      center: initialCenter,
      zoom: initialZoom,
      maxZoom: 20,
      zoomControl: false,
      attributionControl: false,
    });

    if (center && Number.isFinite(center[0]) && Number.isFinite(center[1])) {
      lastCenterKeyRef.current = `${center[0].toFixed(5)},${center[1].toFixed(5)},${zoom}`;
    }

    L.control
      .attribution({
        position: 'bottomright',
        prefix: '<span class="text-[10px] text-slate-500 font-mono">FindMe OpenGeo (OSS)</span>',
      })
      .addTo(map);

    L.control.zoom({position: 'topright'}).addTo(map);

    markerLayersRef.current = L.layerGroup().addTo(map);
    trailLayersRef.current = L.layerGroup().addTo(map);
    leafletMapRef.current = map;

    // Ensure Leaflet recomputes tile bounds after tab switches / container resizes
    const invalidateTimer = window.setTimeout(() => {
      map.invalidateSize({animate: false});
    }, 120);
    const resizeObserver =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            map.invalidateSize({animate: false});
          })
        : null;
    resizeObserver?.observe(containerEl);

    return () => {
      window.clearTimeout(invalidateTimer);
      resizeObserver?.disconnect();
      map.remove();
      leafletMapRef.current = null;
      currentTileLayerRef.current = null;
      labelsTileLayerRef.current = null;
    };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Switch Base Tile Layer (+ optional Esri Hybrid Labels overlay on Satellite mode)
  useEffect(() => {
    const map = leafletMapRef.current;
    if (!map) return;

    if (currentTileLayerRef.current) {
      map.removeLayer(currentTileLayerRef.current);
      currentTileLayerRef.current = null;
    }
    if (labelsTileLayerRef.current) {
      map.removeLayer(labelsTileLayerRef.current);
      labelsTileLayerRef.current = null;
    }

    tileErrorCountRef.current = 0;
    setTileLoadError(null);
    const tileConf = TILE_CONFIG[activeTileMode];
    const tiles = L.tileLayer(tileConf.url, {
      maxZoom: tileConf.maxZoom,
      maxNativeZoom: tileConf.maxNativeZoom,
      attribution: tileConf.attribution,
      crossOrigin: true,
      ...(tileConf.className ? {className: tileConf.className} : {}),
    });
    tiles.on('tileload', () => {
      tileErrorCountRef.current = 0;
      setTileLoadError(null);
    });
    tiles.on('tileerror', () => {
      tileErrorCountRef.current += 1;
      if (tileErrorCountRef.current >= 3) {
        setTileLoadError(`Some map tiles could not be loaded from ${tileConf.name}.`);
      }
    });
    tiles.addTo(map);
    tiles.bringToBack();
    currentTileLayerRef.current = tiles;

    if (activeTileMode === 'satellite' && showSatelliteLabels) {
      const labels = L.tileLayer(SATELLITE_LABELS_URL, {
        maxZoom: 20,
        maxNativeZoom: 18,
        opacity: 0.9,
        crossOrigin: true,
      });
      labels.addTo(map);
      labelsTileLayerRef.current = labels;
    }
  }, [activeTileMode, showSatelliteLabels]);

  // Center map ONLY when sector coordinates genuinely change (prevents snap-back while user pans)
  const centerLat = center?.[0];
  const centerLng = center?.[1];
  useEffect(() => {
    const map = leafletMapRef.current;
    if (!map) return;
    if (
      typeof centerLat === 'number' &&
      typeof centerLng === 'number' &&
      Number.isFinite(centerLat) &&
      Number.isFinite(centerLng)
    ) {
      const nextKey = `${centerLat.toFixed(5)},${centerLng.toFixed(5)},${zoom}`;
      if (lastCenterKeyRef.current !== nextKey) {
        lastCenterKeyRef.current = nextKey;
        map.setView([centerLat, centerLng], zoom, {animate: true});
      }
    }
  }, [centerLat, centerLng, zoom]);

  // Handle explicit focus requests (e.g. "Verify on Satellite Map" at zoom 18)
  useEffect(() => {
    if (!focusRequest) return;
    if (lastFocusNonceRef.current === focusRequest.nonce) return;
    lastFocusNonceRef.current = focusRequest.nonce;

    if (focusRequest.tileMode) {
      setActiveTileMode(focusRequest.tileMode);
    }

    const map = leafletMapRef.current;
    if (map && Number.isFinite(focusRequest.lat) && Number.isFinite(focusRequest.lng)) {
      lastCenterKeyRef.current = `${focusRequest.lat.toFixed(5)},${focusRequest.lng.toFixed(5)},${focusRequest.zoom}`;
      map.invalidateSize({animate: false});
      map.setView([focusRequest.lat, focusRequest.lng], focusRequest.zoom, {animate: true});

      if (focusRequest.markerId) {
        const targetLeaf = markerByIdRef.current.get(focusRequest.markerId);
        if (targetLeaf) {
          window.setTimeout(() => targetLeaf.openPopup(), 250);
        }
        const matchObj = combinedMarkers.find((m) => m.id === focusRequest.markerId);
        if (matchObj) setSelectedMarker(matchObj);
      }
    }
  }, [focusRequest, combinedMarkers]);

  // Render Distinct Sanitized Leaflet Markers & Information Popups
  useEffect(() => {
    const map = leafletMapRef.current;
    const markerGroup = markerLayersRef.current;
    const trailGroup = trailLayersRef.current;
    if (!map || !markerGroup || !trailGroup) return;

    markerGroup.clearLayers();
    trailGroup.clearLayers();
    markerByIdRef.current.clear();

    if (combinedMarkers.length === 0) return;

    const allBounds = L.latLngBounds([]);
    const targetFocusBounds = L.latLngBounds([]);
    const targetSources = new Set<GeoSourceKind>([
      'device_gps',
      'user_share',
      'ip_approximate',
      'social_import',
      'exif_metadata',
      'visual_geo',
    ]);

    for (const marker of combinedMarkers) {
      if (!Number.isFinite(marker.lat) || !Number.isFinite(marker.lng)) continue;
      allBounds.extend([marker.lat, marker.lng]);
      if (targetSources.has(marker.source)) {
        targetFocusBounds.extend([marker.lat, marker.lng]);
      }

      const meta = SOURCE_META[marker.source] || SOURCE_META.user_share;
      const isLiveGps = marker.source === 'device_gps' && marker.freshnessStatus === 'current';
      const safeTitle = escapeHtml(marker.title);
      const safeSubtitle = escapeHtml(marker.subtitle);
      const safeProvider = escapeHtml(marker.provider);
      const safeLayerLabel = escapeHtml(meta.label);
      const safeTimestamp = escapeHtml(formatUtcTimestamp(marker.timestamp));
      const safeFreshness = escapeHtml(formatFreshness(marker.timestamp));

      const ipVal = typeof marker.metadata?.ip === 'string' ? escapeHtml(marker.metadata.ip) : '';
      const hostVal =
        typeof marker.metadata?.resolvedHost === 'string'
          ? escapeHtml(marker.metadata.resolvedHost)
          : '';
      const ispVal =
        typeof marker.metadata?.isp_org === 'string'
          ? escapeHtml(marker.metadata.isp_org)
          : typeof marker.metadata?.org === 'string'
            ? escapeHtml(marker.metadata.org)
            : '';
      const locRole =
        typeof marker.metadata?.locationRole === 'string' ? marker.metadata.locationRole : '';
      const isInfrastructureServer =
        locRole === 'hosting_server' || locRole === 'social_platform_cdn';
      const infoUrl = sanitizeHttpUrl(marker.metadata?.url ?? marker.metadata?.profile_url);

      const osmRefUrl = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(
        String(marker.lat)
      )}&mlon=${encodeURIComponent(String(marker.lng))}#map=18/${encodeURIComponent(
        String(marker.lat)
      )}/${encodeURIComponent(String(marker.lng))}`;
      const earthRefUrl = `https://earth.google.com/web/@${marker.lat.toFixed(6)},${marker.lng.toFixed(
        6
      )},40a,350d,35y,0h,45t,0r`;
      const streetViewUrl = `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${marker.lat.toFixed(
        6
      )},${marker.lng.toFixed(6)}`;

      const glyphShape =
        marker.source === 'ip_approximate'
          ? 'rounded-lg'
          : marker.source === 'earthquake_usgs' || marker.source === 'hazard_eonet'
            ? 'rounded-md'
            : 'rounded-full';

      // No CSS translate offset here: Leaflet already centers the [32,28] box on latlng via iconAnchor [16,14]
      const iconHtml = `
        <div class="relative w-8 h-7 flex items-center justify-center cursor-pointer group">
          ${
            isLiveGps
              ? `<div class="absolute w-10 h-10 rounded-full animate-ping opacity-50 pointer-events-none" style="background-color: ${meta.border}"></div>`
              : ''
          }
          <div class="relative min-w-[28px] h-7 px-1.5 ${glyphShape} flex items-center justify-center shadow-lg border-2 transition-transform duration-150 group-hover:scale-110"
               style="background-color: ${meta.bg}; border-color: ${meta.border}; color: ${meta.text};">
            <span class="text-[9px] font-mono font-bold tracking-tight">${escapeHtml(meta.glyph)}</span>
          </div>
          <div class="absolute -bottom-6 left-1/2 -translate-x-1/2 px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold whitespace-nowrap shadow-md pointer-events-none opacity-0 group-hover:opacity-100 transition-opacity bg-slate-900 text-white z-50">
            ${safeTitle}
          </div>
        </div>
      `;

      const popupHtml = `
        <div style="min-width:240px;max-width:300px;font-family:ui-sans-serif,system-ui,sans-serif;font-size:12px;line-height:1.45;color:#0f172a;">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px;">
            <span style="display:inline-block;padding:1px 6px;border-radius:4px;background:${meta.bg};color:#fff;font-size:10px;font-weight:700;letter-spacing:0.03em;text-transform:uppercase;">
              ${safeLayerLabel}
            </span>
            <span style="font-size:10px;color:#475569;font-family:ui-monospace,monospace;">
              ${safeFreshness}
            </span>
          </div>
          <div style="font-weight:700;font-size:13px;color:#0f172a;margin-bottom:2px;word-break:break-word;">
            ${safeTitle}
          </div>
          <div style="color:#334155;font-size:11px;margin-bottom:6px;word-break:break-word;">
            ${safeSubtitle}
          </div>
          ${
            isInfrastructureServer
              ? `<div style="margin-bottom:6px;padding:4px 6px;border-radius:4px;background:#fef3c7;border:1px solid #f59e0b;color:#92400e;font-size:10px;font-weight:600;">
                   Server / Hosting Infrastructure IP (Not Live Device GPS)
                 </div>`
              : ''
          }
          <div style="border-top:1px solid #e2e8f0;padding-top:6px;font-size:11px;display:grid;gap:3px;">
            <div><strong>Coords:</strong> <span style="font-family:ui-monospace,monospace;">${marker.lat.toFixed(5)}, ${marker.lng.toFixed(5)}</span></div>
            ${ipVal ? `<div><strong>IP Address:</strong> <span style="font-family:ui-monospace,monospace;color:#3730a3;">${ipVal}</span></div>` : ''}
            ${hostVal ? `<div><strong>Host:</strong> <span style="font-family:ui-monospace,monospace;">${hostVal}</span></div>` : ''}
            ${ispVal ? `<div><strong>Network / ISP:</strong> ${ispVal}</div>` : ''}
            <div><strong>Last Update:</strong> <span style="font-family:ui-monospace,monospace;">${safeTimestamp}</span></div>
            <div><strong>Source:</strong> ${safeProvider}</div>
            <div style="margin-top:5px;padding-top:5px;border-top:1px solid #e2e8f0;display:flex;flex-wrap:wrap;gap:8px;font-size:10.5px;font-weight:600;">
              <a href="${escapeHtml(osmRefUrl)}" target="_blank" rel="noopener noreferrer" style="color:#2563eb;text-decoration:underline;">OSM</a>
              <a href="${escapeHtml(earthRefUrl)}" target="_blank" rel="noopener noreferrer" style="color:#0f766e;text-decoration:underline;">Google Earth</a>
              <a href="${escapeHtml(streetViewUrl)}" target="_blank" rel="noopener noreferrer" style="color:#4f46e5;text-decoration:underline;">Street View</a>
              ${infoUrl ? `<a href="${escapeHtml(infoUrl)}" target="_blank" rel="noopener noreferrer" style="color:#334155;text-decoration:underline;">Source &rarr;</a>` : ''}
            </div>
          </div>
        </div>
      `;

      const customIcon = L.divIcon({
        className: 'custom-leaflet-marker',
        html: iconHtml,
        iconSize: [32, 28],
        iconAnchor: [16, 14],
        popupAnchor: [0, -14],
      });

      const leafMarker = L.marker([marker.lat, marker.lng], {icon: customIcon});
      leafMarker.bindPopup(popupHtml, {maxWidth: 320, closeButton: true});
      leafMarker.on('click', () => {
        setSelectedMarker(marker);
        if (onSelectMarker) onSelectMarker(marker);
      });

      markerGroup.addLayer(leafMarker);
      markerByIdRef.current.set(marker.id, leafMarker);

      if (marker.historyTrail && marker.historyTrail.length > 1) {
        const polyline = L.polyline(marker.historyTrail, {
          color: meta.border,
          weight: 3,
          dashArray: '4, 6',
          opacity: 0.8,
        });
        trailGroup.addLayer(polyline);
      }
    }

    // Only auto-fit bounds when caller did NOT specify an explicit sector center
    if (!center) {
      const fitTarget = targetFocusBounds.isValid() ? targetFocusBounds : allBounds;
      if (combinedMarkers.length === 1) {
        map.panTo([combinedMarkers[0].lat, combinedMarkers[0].lng]);
        if (map.getZoom() < 11) map.setZoom(12);
      } else if (fitTarget.isValid() && !selectedMarker) {
        map.fitBounds(fitTarget, {padding: [40, 40], maxZoom: 15});
      }
    }
  }, [combinedMarkers, center, onSelectMarker]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleCopyCoordinates = (lat: number, lng: number) => {
    navigator.clipboard.writeText(`${lat.toFixed(6)}, ${lng.toFixed(6)}`);
    setCopiedCoords(true);
    setTimeout(() => setCopiedCoords(false), 2000);
  };

  const handleRecenter = () => {
    const map = leafletMapRef.current;
    if (!map || combinedMarkers.length === 0) return;
    if (combinedMarkers.length === 1) {
      map.setView([combinedMarkers[0].lat, combinedMarkers[0].lng], 12);
    } else {
      const bounds = L.latLngBounds(combinedMarkers.map((m) => [m.lat, m.lng]));
      if (bounds.isValid()) map.fitBounds(bounds, {padding: [30, 30]});
    }
  };

  const toggleEnvironmentLayers = (show: boolean) => {
    setLayerVisibility((prev) => ({
      ...prev,
      earthquake_usgs: show,
      hazard_eonet: show,
      weather_noaa: show,
      weather_meteo: show,
      aviation_adsb: show,
      camera_public: show,
      satellite_pass: show,
    }));
  };

  const activeFocus = selectedMarker || combinedMarkers[0] || null;
  const activeFocusIp =
    typeof activeFocus?.metadata?.ip === 'string' ? activeFocus.metadata.ip : null;

  const layerControls: Array<{
    kind: GeoSourceKind;
    label: string;
    Icon: React.ComponentType<{className?: string}>;
  }> = [
    {kind: 'ip_approximate', label: 'Authorized IP Geo', Icon: Server},
    {kind: 'device_gps', label: 'Device GPS', Icon: Wifi},
    {kind: 'user_share', label: 'Shared GPS', Icon: Users},
    {kind: 'social_import', label: 'Social Location', Icon: Globe},
    {kind: 'exif_metadata', label: 'EXIF GPS', Icon: MapPin},
    {kind: 'visual_geo', label: 'Visual Geo', Icon: Search},
    {kind: 'earthquake_usgs', label: 'Earthquakes (USGS)', Icon: Radio},
    {kind: 'hazard_eonet', label: 'Hazards (NASA)', Icon: AlertCircle},
    {kind: 'weather_noaa', label: 'Weather Alerts (NOAA)', Icon: ShieldAlert},
    {kind: 'weather_meteo', label: 'Weather (Open-Meteo)', Icon: CloudSun},
    {kind: 'aviation_adsb', label: 'Aircraft (ADS-B)', Icon: Plane},
    {kind: 'camera_public', label: 'Public CCTVs (OSM)', Icon: Camera},
    {kind: 'satellite_pass', label: 'Satellites (CelesTrak)', Icon: Satellite},
  ];

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-slate-50 dark:bg-slate-950/60 shadow-sm flex flex-col">
      {/* Header & Open-Source Tile Selector */}
      <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="p-1.5 rounded-lg bg-blue-500/10 text-blue-600 dark:text-blue-400 font-semibold flex items-center gap-1.5">
            <Globe className="w-4 h-4" />
            <span className="font-mono uppercase text-[11px] tracking-wider">
              FindMe OpenGeo (Open-Source)
            </span>
          </div>
          {caption && (
            <span className="font-semibold text-slate-800 dark:text-slate-200">{caption}</span>
          )}
          <span className="font-mono text-[11px] px-2 py-0.5 rounded-md bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border border-emerald-500/20 tabular-nums">
            {combinedMarkers.length} Visible Marker{combinedMarkers.length === 1 ? '' : 's'}
          </span>
          {liveStreamConnected && (
            <span className="inline-flex items-center gap-1 text-[10px] font-mono text-emerald-600 dark:text-emerald-400 font-semibold">
              <Radio className="w-3 h-3" />
              <span>24/7 SSE STREAM</span>
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-100 dark:bg-slate-950 p-0.5 text-[11px]">
            {(
              [
                ['osm', 'OSM Street'],
                ['satellite', 'Satellite'],
                ['dark', 'OSM Dark'],
                ['topo', 'OpenTopo'],
              ] as const
            ).map(([mode, label]) => (
              <button
                key={mode}
                type="button"
                onClick={() => setActiveTileMode(mode)}
                className={`px-2.5 py-1 rounded-md font-medium transition-colors whitespace-nowrap ${
                  activeTileMode === mode
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {activeTileMode === 'satellite' && (
            <button
              type="button"
              onClick={() => setShowSatelliteLabels((v) => !v)}
              className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                showSatelliteLabels
                  ? 'border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
              title="Toggle place and boundary labels over Satellite imagery"
            >
              Labels {showSatelliteLabels ? 'On' : 'Off'}
            </button>
          )}

          {allowAutoGps && (
            <button
              type="button"
              onClick={() => {
                setSelectedMarker(null);
                if (gpsActive && localGpsCoords && leafletMapRef.current) {
                  leafletMapRef.current.setView([localGpsCoords.lat, localGpsCoords.lng], 15, {
                    animate: true,
                  });
                } else {
                  hasCenteredLiveGpsRef.current = false;
                  setGpsConsent(true);
                  setGpsActive(true);
                }
              }}
              title="Lock & Center on My Live Device GPS"
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-semibold transition-colors whitespace-nowrap shrink-0 ${
                gpsActive && localGpsCoords
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20'
              }`}
            >
              <Wifi className="w-3.5 h-3.5" />
              <span>{gpsActive && localGpsCoords ? 'Live GPS Active' : 'Locate Me (GPS)'}</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleRecenter}
            title="Recenter Map Bounds"
            className="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          >
            <Crosshair className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Layer Visibility Controls & Coordinate Jump */}
      {!compact && (
      <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800/80 bg-slate-50/80 dark:bg-slate-950/40 flex flex-col gap-2 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[11px] font-medium text-slate-500 flex items-center gap-1 mr-1">
              <Filter className="w-3 h-3" />
              <span>Layer Controls:</span>
            </span>
            {layerControls.map(({kind, label, Icon}) => {
              const isVisible = layerVisibility[kind];
              const meta = SOURCE_META[kind];
              const count = countsBySource[kind] ?? 0;
              return (
                <button
                  key={kind}
                  type="button"
                  onClick={() =>
                    setLayerVisibility((prev) => ({
                      ...prev,
                      [kind]: !prev[kind],
                    }))
                  }
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md border text-[11px] font-medium transition-all ${
                    isVisible
                      ? 'border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xs font-semibold'
                      : 'border-transparent text-slate-400 opacity-55 hover:opacity-100'
                  }`}
                  style={{color: isVisible ? meta.bg : undefined}}
                  title={`${isVisible ? 'Hide' : 'Show'} ${label} layer`}
                >
                  {isVisible ? <Eye className="w-3 h-3 opacity-80" /> : <EyeOff className="w-3 h-3" />}
                  <Icon className="w-3 h-3" />
                  <span>{label}</span>
                  {count > 0 && (
                    <span className="font-mono text-[10px] opacity-80 tabular-nums">({count})</span>
                  )}
                </button>
              );
            })}
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => toggleEnvironmentLayers(true)}
              className="px-2 py-0.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[10px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Show Public Env
            </button>
            <button
              type="button"
              onClick={() => toggleEnvironmentLayers(false)}
              className="px-2 py-0.5 rounded border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-[10px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Targets Only
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-[11px] text-slate-500 dark:text-slate-400">
            Click any marker for an information popup with coordinates, IP address, timestamp of last update, and public source attribution.
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setManualCoordsError(null);
                const trimmed = manualCoordsInput.trim();
                if (!trimmed) return;
                const parts = trimmed.split(/[\s,]+/);
                if (parts.length < 2) {
                  setManualCoordsError('Use "lat, lng"');
                  return;
                }
                const lat = Number(parts[0]);
                const lng = Number(parts[1]);
                if (
                  !Number.isFinite(lat) ||
                  !Number.isFinite(lng) ||
                  lat < -90 ||
                  lat > 90 ||
                  lng < -180 ||
                  lng > 180
                ) {
                  setManualCoordsError('Invalid coords');
                  return;
                }
                leafletMapRef.current?.flyTo([lat, lng], 13);
              }}
              className="flex items-center gap-1"
            >
              <input
                type="text"
                value={manualCoordsInput}
                onChange={(e) => setManualCoordsInput(e.target.value)}
                placeholder="Lat, Lng jump..."
                className="px-2 py-1 rounded-md text-[11px] font-mono border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 w-32 focus:outline-hidden focus:border-blue-500"
              />
              <button
                type="submit"
                className="px-2 py-1 rounded-md text-[11px] font-medium bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-300 dark:hover:bg-slate-700"
              >
                Go
              </button>
              {manualCoordsError && (
                <span className="text-[10px] text-red-500 font-medium">{manualCoordsError}</span>
              )}
            </form>

            <div className="relative">
              <Search className="w-3 h-3 absolute left-2.5 top-2 text-slate-400 pointer-events-none" />
              <input
                type="text"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Filter IP, host, marker..."
                className="pl-7 pr-3 py-1 rounded-md text-[11px] border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 w-44 focus:outline-hidden focus:border-blue-500"
              />
            </div>
          </div>
        </div>
      </div>
      )}

      {/* Main Open-Source Map Container */}
      <div className="relative w-full isolate">
        <div ref={mapContainerRef} className={`w-full ${heightClass} z-0`} />

        {tileLoadError && (
          <div className="absolute top-3 left-3 z-40 max-w-md p-2.5 rounded-lg bg-amber-50 dark:bg-amber-950/80 border border-amber-300 dark:border-amber-800 text-[11px] text-amber-800 dark:text-amber-200 flex items-start gap-2 shadow-md">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <div className="flex-1">
              <span>{tileLoadError}</span>
              <button
                type="button"
                onClick={() => setActiveTileMode('osm')}
                className="block font-semibold underline mt-0.5 text-amber-900 dark:text-amber-100"
              >
                Switch to OpenStreetMap
              </button>
            </div>
          </div>
        )}

        {/* Active Focus Telemetry Inspector */}
        {activeFocus && (
          <div className="absolute bottom-3 left-3 z-40 max-w-sm rounded-lg border border-slate-200 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 p-3 shadow-lg backdrop-blur-xs text-xs space-y-1.5">
            <div className="flex items-start justify-between gap-2">
              <div className="font-bold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <span
                  className="w-2.5 h-2.5 rounded-full shrink-0"
                  style={{
                    backgroundColor: SOURCE_META[activeFocus.source]?.bg || '#2563eb',
                  }}
                />
                <span className="truncate max-w-[200px]">{activeFocus.title}</span>
              </div>
              <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 uppercase">
                {SOURCE_META[activeFocus.source]?.label || activeFocus.source}
              </span>
            </div>
            <div className="text-[11px] text-slate-600 dark:text-slate-400">
              {activeFocus.subtitle}
            </div>
            {activeFocusIp && (
              <div className="text-[11px] font-mono text-indigo-700 dark:text-indigo-300">
                IP: {activeFocusIp}
                {typeof activeFocus.metadata?.resolvedHost === 'string'
                  ? ` · ${activeFocus.metadata.resolvedHost}`
                  : ''}
              </div>
            )}
            <div className="text-[10px] text-slate-500 dark:text-slate-400 space-y-0.5">
              <div>
                Updated: <span className="font-mono">{formatUtcTimestamp(activeFocus.timestamp)}</span> (
                {formatFreshness(activeFocus.timestamp)})
              </div>
              <div className="truncate" title={activeFocus.provider}>
                Source: {activeFocus.provider}
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-100 dark:border-slate-800 text-[11px]">
              <span className="font-mono text-emerald-700 dark:text-emerald-400 font-semibold tabular-nums">
                {activeFocus.lat.toFixed(5)}, {activeFocus.lng.toFixed(5)}
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => handleCopyCoordinates(activeFocus.lat, activeFocus.lng)}
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 font-medium"
                >
                  <Copy className="w-3 h-3" />
                  <span>{copiedCoords ? 'Copied' : 'Copy'}</span>
                </button>
                <a
                  href={`https://www.openstreetmap.org/?mlat=${encodeURIComponent(
                    String(activeFocus.lat)
                  )}&mlon=${encodeURIComponent(String(activeFocus.lng))}#map=18/${encodeURIComponent(
                    String(activeFocus.lat)
                  )}/${encodeURIComponent(String(activeFocus.lng))}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-blue-600 dark:text-blue-400 font-semibold hover:underline"
                >
                  <span>OSM</span>
                  <ArrowUpRight className="w-3 h-3" />
                </a>
                <a
                  href={`https://earth.google.com/web/@${activeFocus.lat.toFixed(6)},${activeFocus.lng.toFixed(
                    6
                  )},40a,350d,35y,0h,45t,0r`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-teal-700 dark:text-teal-400 font-semibold hover:underline"
                >
                  <span>Earth</span>
                  <ArrowUpRight className="w-3 h-3" />
                </a>
                <a
                  href={`https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${activeFocus.lat.toFixed(
                    6
                  )},${activeFocus.lng.toFixed(6)}`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded text-indigo-600 dark:text-indigo-400 font-semibold hover:underline"
                >
                  <span>Street</span>
                  <ArrowUpRight className="w-3 h-3" />
                </a>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Authorized Browser GPS Location Sharing Controller */}
      {showLiveGpsController && (
        <div className="p-4 border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
              <div>
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  Authorized Device GPS Location Adapter
                </span>
                <span className="ml-2 font-mono text-[10px] text-slate-500">
                  (W3C Geolocation API · Explicit Consent Required)
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <span className="text-[11px] text-slate-500">Permission Status:</span>
              <span
                className={`font-mono text-[11px] font-semibold px-2 py-0.5 rounded uppercase ${
                  gpsPermissionStatus === 'granted'
                    ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                    : gpsPermissionStatus === 'denied'
                      ? 'bg-red-500/10 text-red-700 dark:text-red-400'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-400'
                }`}
              >
                {gpsPermissionStatus}
              </span>
            </div>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
            <div className="flex items-start gap-2 max-w-xl">
              <input
                type="checkbox"
                id="gps-consent-toggle"
                checked={gpsConsent}
                onChange={(e) => {
                  setGpsConsent(e.target.checked);
                  if (!e.target.checked && gpsActive) {
                    setGpsActive(false);
                  }
                }}
                className="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <label
                htmlFor="gps-consent-toggle"
                className="text-slate-600 dark:text-slate-300 text-[11px] leading-relaxed cursor-pointer"
              >
                I explicitly authorize streaming my device&apos;s live GPS coordinates into FindMe. Coordinates are plotted only while active sharing is authorized.
              </label>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {!gpsActive ? (
                <button
                  type="button"
                  disabled={!gpsConsent}
                  onClick={() => setGpsActive(true)}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 text-white font-semibold text-xs hover:bg-emerald-700 transition-colors disabled:opacity-50"
                >
                  <Wifi className="w-3.5 h-3.5" />
                  <span>Start Authorized GPS</span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setGpsActive(false);
                    if (authSession) {
                      void fetch('/api/geo/sharing/stop', {
                        method: 'POST',
                        headers: {
                          'Content-Type': 'application/json',
                          Authorization: `Bearer ${authSession.token}`,
                        },
                        body: JSON.stringify({deviceId: `browser-device-${authSession.handle}`}),
                      });
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-red-600 text-white font-semibold text-xs hover:bg-red-700 transition-colors"
                >
                  <StopCircle className="w-3.5 h-3.5" />
                  <span>Revoke / Stop Sharing</span>
                </button>
              )}
            </div>
          </div>

          {gpsError && (
            <div className="p-2.5 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/30 text-red-700 dark:text-red-300 text-[11px] flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0" />
              <span>{gpsError}</span>
            </div>
          )}

          {localGpsCoords && gpsActive && (
            <div className="p-2.5 rounded-lg border border-emerald-200 dark:border-emerald-800/60 bg-emerald-50/70 dark:bg-emerald-950/20 text-[11px] flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2 font-mono text-emerald-800 dark:text-emerald-300 tabular-nums">
                <span className="font-bold">Live GPS Fix:</span>
                <span>
                  {localGpsCoords.lat.toFixed(6)}, {localGpsCoords.lng.toFixed(6)}
                </span>
                <span>(±{localGpsCoords.accuracy}m accuracy)</span>
                {localGpsCoords.speed !== undefined && <span>{localGpsCoords.speed} m/s</span>}
              </div>
              <span className="text-[10px] text-emerald-600 dark:text-emerald-400 font-mono">
                Fresh: {formatFreshness(localGpsCoords.updatedAt)}
              </span>
            </div>
          )}
        </div>
      )}

      {/* Marker Explorer Strip */}
      {combinedMarkers.length > 1 && (
        <div className="px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/50 flex flex-wrap gap-2 max-h-32 overflow-y-auto">
          {combinedMarkers.map((m) => {
            const isSelected = selectedMarker?.id === m.id;
            const meta = SOURCE_META[m.source] || SOURCE_META.user_share;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => {
                  setSelectedMarker(m);
                  if (leafletMapRef.current) {
                    leafletMapRef.current.setView([m.lat, m.lng], 13);
                  }
                  if (onSelectMarker) onSelectMarker(m);
                }}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono transition-colors ${
                  isSelected
                    ? 'border-blue-500 bg-blue-500/10 text-blue-700 dark:text-blue-300 font-semibold'
                    : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:border-blue-400'
                }`}
              >
                <span
                  className="w-2 h-2 rounded-full shrink-0"
                  style={{backgroundColor: meta.bg}}
                />
                <span className="font-sans truncate max-w-[130px]">{m.title}</span>
                <span className="tabular-nums">
                  {m.lat.toFixed(4)}, {m.lng.toFixed(4)}
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
};
