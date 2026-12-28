import React, {useCallback, useEffect, useMemo, useState} from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  Bookmark,
  Check,
  CheckCircle2,
  CloudSun,
  Crosshair,
  Eye,
  EyeOff,
  Flame,
  Globe,
  Layers,
  MapPin,
  Navigation,
  Plane,
  Radio,
  RefreshCw,
  Satellite,
  Search,
  Server,
  ShieldCheck,
  StopCircle,
  Video,
  Wind,
} from 'lucide-react';
import type {
  InvestigationResult,
  IpGeolocationLookupResult,
  MapFocusRequest,
  MyIpTelemetry,
  OpenMapLocationSession,
  PinnedObservable,
  PublicEnvironmentBundle,
  TargetType,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';
import {UnifiedGeospatialMap, type UnifiedMapMarker} from './UnifiedGeospatialMap';
import {SolarChronoPanel} from './SolarChronoPanel';

interface OpenGeoMapViewProps {
  authSession: {
    token: string;
    transportKeyBase64: string;
    handle: string;
  } | null;
  activeResult: InvestigationResult | null;
  myIpTelemetry: MyIpTelemetry | null;
  loadingMyIp?: boolean;
  onRefreshMyIp?: () => void;
  onPinObservable: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues: Set<string>;
  isDark?: boolean;
  onPivotTarget?: (target: string, type?: TargetType) => void;
  extraMarkers?: UnifiedMapMarker[];
  focusRequest?: MapFocusRequest | null;
  onOpenVisualGeo?: () => void;
}

function formatUtcShort(iso?: string): string {
  if (!iso) return '—';
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso;
  return new Date(ms).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export const OpenGeoMapView: React.FC<OpenGeoMapViewProps> = ({
  authSession,
  activeResult,
  myIpTelemetry,
  loadingMyIp = false,
  onRefreshMyIp,
  onPinObservable,
  pinnedValues,
  isDark = false,
  onPivotTarget,
  extraMarkers = [],
  focusRequest = null,
  onOpenVisualGeo,
}) => {
  const [bundle, setBundle] = useState<PublicEnvironmentBundle | null>(null);
  const [sessions, setSessions] = useState<OpenMapLocationSession[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);

  // Inbuilt 24/7 Secure IP Geolocator state
  const [ipQueryInput, setIpQueryInput] = useState('');
  const [ipLookupLoading, setIpLookupLoading] = useState(false);
  const [ipLookupError, setIpLookupError] = useState<string | null>(null);
  const [manualIpResults, setManualIpResults] = useState<IpGeolocationLookupResult[]>([]);

  // Visualization option toggles (Authorized IP Geolocator always active 24/7 by default)
  const [showAuthorizedIpGeo, setShowAuthorizedIpGeo] = useState(true);
  const [includeOperatorNetworkIp, setIncludeOperatorNetworkIp] = useState(true);
  const [showPublicEnvironment, setShowPublicEnvironment] = useState(true);

  // Consent-based browser GPS state (synced directly with UnifiedGeospatialMap)
  const [sharingConsent, setSharingConsent] = useState(false);
  const [isSharingLive, setIsSharingLive] = useState(false);
  const [localGps, setLocalGps] = useState<{
    lat: number;
    lng: number;
    accuracy?: number;
    updatedAt: string;
  } | null>(null);

  // Determine active sector center:
  // 1. Live Authorized Device GPS -> 2. Manual IP Lookup -> 3. Photo EXIF GPS ->
  // 4. Target Public Profile Location -> 5. Direct Target IP/Domain ->
  // 6. Operator Public Network IP -> 7. Hosting/Platform Server Fallback -> 8. Default
  const sectorCoords = useMemo<{lat: number; lng: number; label: string}>(() => {
    if (localGps && isSharingLive) {
      return {
        lat: localGps.lat,
        lng: localGps.lng,
        label: `Live Device GPS (±${localGps.accuracy ?? 15}m)`,
      };
    }

    const latestManualIp = manualIpResults[0];
    if (
      latestManualIp?.geoIp?.latitude !== undefined &&
      latestManualIp?.geoIp?.longitude !== undefined
    ) {
      return {
        lat: latestManualIp.geoIp.latitude,
        lng: latestManualIp.geoIp.longitude,
        label:
          [latestManualIp.geoIp.city, latestManualIp.geoIp.country].filter(Boolean).join(', ') ||
          latestManualIp.resolvedIp,
      };
    }

    if (
      typeof activeResult?.faceIntel?.exifLocation?.lat === 'number' &&
      typeof activeResult?.faceIntel?.exifLocation?.lng === 'number'
    ) {
      return {
        lat: activeResult.faceIntel.exifLocation.lat,
        lng: activeResult.faceIntel.exifLocation.lng,
        label: activeResult.faceIntel.exifLocation.label || activeResult.target,
      };
    }

    const socialLoc = activeResult?.profileLocations?.find(
      (l) => typeof l.latitude === 'number' && typeof l.longitude === 'number'
    );
    if (socialLoc && typeof socialLoc.latitude === 'number' && typeof socialLoc.longitude === 'number') {
      return {
        lat: socialLoc.latitude,
        lng: socialLoc.longitude,
        label: socialLoc.resolvedAddress || socialLoc.locationText || activeResult?.target || 'Social Sector',
      };
    }

    const isDirectIpOrDomainTarget =
      activeResult?.detectedType === 'ip' ||
      activeResult?.detectedType === 'domain' ||
      activeResult?.detectedType === 'url' ||
      activeResult?.geoIp?.locationRole === 'target_direct_ip';

    if (
      isDirectIpOrDomainTarget &&
      activeResult?.geoIp?.latitude !== undefined &&
      activeResult?.geoIp?.longitude !== undefined
    ) {
      return {
        lat: activeResult.geoIp.latitude,
        lng: activeResult.geoIp.longitude,
        label:
          [activeResult.geoIp.city, activeResult.geoIp.country].filter(Boolean).join(', ') ||
          activeResult.geoIp.ip,
      };
    }

    if (
      includeOperatorNetworkIp &&
      myIpTelemetry?.geoIp?.latitude !== undefined &&
      myIpTelemetry?.geoIp?.longitude !== undefined
    ) {
      return {
        lat: myIpTelemetry.geoIp.latitude,
        lng: myIpTelemetry.geoIp.longitude,
        label:
          [myIpTelemetry.geoIp.city, myIpTelemetry.geoIp.country].filter(Boolean).join(', ') ||
          myIpTelemetry.ip,
      };
    }

    if (
      activeResult?.geoIp?.latitude !== undefined &&
      activeResult?.geoIp?.longitude !== undefined
    ) {
      return {
        lat: activeResult.geoIp.latitude,
        lng: activeResult.geoIp.longitude,
        label:
          [activeResult.geoIp.city, activeResult.geoIp.country].filter(Boolean).join(', ') ||
          activeResult.geoIp.ip,
      };
    }

    return {
      lat: 51.5074,
      lng: -0.1278,
      label: 'Global Default Sector (London)',
    };
  }, [localGps, isSharingLive, activeResult, manualIpResults, includeOperatorNetworkIp, myIpTelemetry]);

  const fetchPublicEnvironment = useCallback(
    async (lat: number, lng: number) => {
      setLoading(true);
      setError(null);
      try {
        const res = await fetch(
          `/api/geo/environment?lat=${encodeURIComponent(String(lat))}&lng=${encodeURIComponent(
            String(lng)
          )}&radiusKm=25`
        );
        if (!res.ok) throw new Error(`Public environment fetch failed (${res.status})`);
        const data = (await res.json()) as PublicEnvironmentBundle;
        setBundle(data);
        setLastUpdatedAt(data.timestamp || new Date().toISOString());

        if (authSession) {
          const sessRes = await fetch('/api/geo/sessions', {
            headers: {Authorization: `Bearer ${authSession.token}`},
          });
          if (sessRes.ok) {
            const sJson = (await sessRes.json()) as {
              sessions?: OpenMapLocationSession[];
              sealed?: SealedAesPayload;
            };
            if (sJson.sealed) {
              const dec = await decryptTransportAes256<{sessions: OpenMapLocationSession[]}>(
                sJson.sealed,
                authSession.transportKeyBase64
              );
              setSessions(dec.sessions || []);
            } else if (Array.isArray(sJson.sessions)) {
              setSessions(sJson.sessions);
            }
          }
        }
      } catch (err) {
        setError(
          err instanceof Error ? err.message : 'Unable to sync public environmental telemetry.'
        );
      } finally {
        setLoading(false);
      }
    },
    [authSession]
  );

  // Initial sync & sector changes
  useEffect(() => {
    void fetchPublicEnvironment(sectorCoords.lat, sectorCoords.lng);
  }, [sectorCoords.lat, sectorCoords.lng, fetchPublicEnvironment]);

  // 24/7 30-second live refresh cycle when enabled
  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void fetchPublicEnvironment(sectorCoords.lat, sectorCoords.lng);
    }, 30_000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, sectorCoords.lat, sectorCoords.lng, fetchPublicEnvironment]);

  // Secure Backend IP Geolocation Request
  const handleRunIpGeolocator = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authSession) return;
    const clean = ipQueryInput.trim();
    if (!clean) return;

    setIpLookupLoading(true);
    setIpLookupError(null);
    try {
      const res = await fetch('/api/geo/ip-lookup', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({query: clean}),
      });
      const raw = (await res.json()) as {
        sealed?: SealedAesPayload;
        error?: string;
      };
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Secure backend IP geolocation request failed.');
      }
      const decrypted = await decryptTransportAes256<IpGeolocationLookupResult>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setManualIpResults((prev) => {
        const filtered = prev.filter((item) => item.resolvedIp !== decrypted.resolvedIp);
        return [decrypted, ...filtered].slice(0, 8);
      });
      setShowAuthorizedIpGeo(true);
    } catch (err) {
      setIpLookupError(err instanceof Error ? err.message : 'IP geolocation lookup failed.');
    } finally {
      setIpLookupLoading(false);
    }
  };

  // Start / Stop Consent-Based Device GPS Broadcast (single watch loop driven by UnifiedGeospatialMap)
  const handleToggleLiveSharing = () => {
    if (!authSession) return;

    if (isSharingLive) {
      setIsSharingLive(false);
      setLocalGps(null);
      void fetch('/api/geo/sharing/stop', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({deviceId: `browser-device-${authSession.handle}`}),
      }).then(() => fetchPublicEnvironment(sectorCoords.lat, sectorCoords.lng));
      return;
    }

    if (!('geolocation' in navigator)) {
      setError('Geolocation API is not supported by your browser.');
      return;
    }

    setError(null);
    setSharingConsent(true);
    setIsSharingLive(true);
  };

  const foundSocialAccounts = useMemo(() => {
    return (activeResult?.usernameChecks ?? []).filter(
      (u) => u.status === 'found' && u.matchConfidence !== 'uncorrelated'
    );
  }, [activeResult?.usernameChecks]);

  // Compile unified open-source markers with strict ID deduplication & full source attributions
  const mapMarkers = useMemo<UnifiedMapMarker[]>(() => {
    const list: UnifiedMapMarker[] = [];
    const seenIds = new Set<string>();
    const pushUnique = (marker: UnifiedMapMarker) => {
      if (!marker.id || seenIds.has(marker.id)) return;
      if (!Number.isFinite(marker.lat) || !Number.isFinite(marker.lng)) return;
      seenIds.add(marker.id);
      list.push(marker);
    };

    // 0. Visual Geolocation / Frame Forensic Candidates
    for (const vm of extraMarkers) {
      pushUnique(vm);
    }

    // 1. Active Target Public Locations (EXIF, Social Location Disclosures, BSSID)
    if (
      typeof activeResult?.faceIntel?.exifLocation?.lat === 'number' &&
      typeof activeResult?.faceIntel?.exifLocation?.lng === 'number'
    ) {
      pushUnique({
        id: `target-exif-${activeResult.target}`,
        title: `${activeResult.target} · EXIF Photo GPS`,
        subtitle: activeResult.faceIntel.exifLocation.label,
        source: 'exif_metadata',
        provider: activeResult.faceIntel.exifLocation.source || 'Image EXIF GPS IFD0',
        lat: activeResult.faceIntel.exifLocation.lat,
        lng: activeResult.faceIntel.exifLocation.lng,
        timestamp: activeResult.faceIntel.captureTimestamp || activeResult.timestamp,
        verificationStatus: 'verified',
        freshnessStatus: 'current',
        consentStatus: 'public_sensor',
      });
    }

    for (const [idx, loc] of (activeResult?.profileLocations ?? []).entries()) {
      if (typeof loc.latitude === 'number' && typeof loc.longitude === 'number') {
        pushUnique({
          id: `target-social-loc-${idx}-${loc.latitude.toFixed(4)}-${loc.longitude.toFixed(4)}`,
          title: `${activeResult?.target || 'Target'} · ${loc.locationText}`,
          subtitle: loc.resolvedAddress || loc.snippet || `Disclosed on ${loc.source}`,
          source: 'social_import',
          provider: `${loc.source} (Public Profile Disclosure)`,
          lat: loc.latitude,
          lng: loc.longitude,
          timestamp: loc.publishedAt || activeResult?.timestamp || new Date().toISOString(),
          verificationStatus: loc.confidence === 'high' ? 'verified' : 'approximate',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
          metadata: loc.evidenceUrl ? {url: loc.evidenceUrl} : undefined,
        });
      }
    }

    for (const [idx, acct] of (activeResult?.usernameChecks ?? []).entries()) {
      if (
        acct.status === 'found' &&
        typeof acct.latitude === 'number' &&
        typeof acct.longitude === 'number'
      ) {
        pushUnique({
          id: `target-acct-loc-${acct.platform}-${idx}`,
          title: `${acct.handle || activeResult?.target} (${acct.platform})`,
          subtitle: acct.resolvedAddress || acct.locationLabel || 'Public profile location enabled',
          source: 'social_import',
          provider: `${acct.platform} Public Profile`,
          lat: acct.latitude,
          lng: acct.longitude,
          timestamp: activeResult?.timestamp || new Date().toISOString(),
          verificationStatus: acct.locationPrecision === 'exact_venue' ? 'verified' : 'approximate',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
          metadata: {
            url: acct.url,
          },
        });
      }
    }

    for (const [idx, bssid] of (activeResult?.macIntel?.bssidLocations ?? []).entries()) {
      if (typeof bssid.latitude === 'number' && typeof bssid.longitude === 'number') {
        pushUnique({
          id: `target-bssid-${idx}-${bssid.latitude.toFixed(4)}`,
          title: `Wi-Fi BSSID · ${activeResult?.target}`,
          subtitle: bssid.address || [bssid.city, bssid.country].filter(Boolean).join(', '),
          source: 'social_import',
          provider: bssid.source,
          lat: bssid.latitude,
          lng: bssid.longitude,
          timestamp: bssid.lastSeen || activeResult?.timestamp || new Date().toISOString(),
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
        });
      }
    }

    // 2. Authorized IP Geolocation Layer (Target Auto-Resolved IP + Manual Secure Lookups + Optional Operator Network IP)
    if (showAuthorizedIpGeo) {
      if (
        activeResult?.geoIp &&
        typeof activeResult.geoIp.latitude === 'number' &&
        typeof activeResult.geoIp.longitude === 'number'
      ) {
        const place = [activeResult.geoIp.city, activeResult.geoIp.region, activeResult.geoIp.country]
          .filter(Boolean)
          .join(', ');
        const isInfraServer =
          activeResult.geoIp.locationRole === 'hosting_server' ||
          activeResult.geoIp.locationRole === 'social_platform_cdn';
        pushUnique({
          id: `target-geoip-${activeResult.geoIp.ip}`,
          title: isInfraServer
            ? `Server Host IP: ${activeResult.geoIp.ip}`
            : `Target IP: ${activeResult.geoIp.ip}`,
          subtitle: [
            activeResult.geoIp.resolvedHost ? `Host: ${activeResult.geoIp.resolvedHost}` : null,
            place || 'Public Network',
            activeResult.geoIp.org || activeResult.geoIp.isp,
          ]
            .filter(Boolean)
            .join(' · '),
          source: 'ip_approximate',
          provider:
            activeResult.geoIp.attribution || 'FindMe Secure Backend IP Geolocator (IPWhois / IPinfo)',
          lat: activeResult.geoIp.latitude,
          lng: activeResult.geoIp.longitude,
          timestamp: activeResult.geoIp.updatedAt || activeResult.timestamp,
          verificationStatus: 'approximate',
          freshnessStatus: 'current',
          consentStatus: 'authorized',
          metadata: {
            ip: activeResult.geoIp.ip,
            resolvedHost: activeResult.geoIp.resolvedHost,
            isp_org: activeResult.geoIp.org ?? activeResult.geoIp.isp,
            locationRole: activeResult.geoIp.locationRole,
          },
        });
      }

      for (const lookup of manualIpResults) {
        if (
          typeof lookup.geoIp.latitude === 'number' &&
          typeof lookup.geoIp.longitude === 'number'
        ) {
          const place = [lookup.geoIp.city, lookup.geoIp.region, lookup.geoIp.country]
            .filter(Boolean)
            .join(', ');
          pushUnique({
            id: `manual-ip-${lookup.resolvedIp}`,
            title: `IP Geo: ${lookup.resolvedIp}`,
            subtitle: [
              lookup.resolvedHost ? `Host: ${lookup.resolvedHost}` : null,
              place || 'Public Routing Node',
              lookup.geoIp.org || lookup.geoIp.isp,
            ]
              .filter(Boolean)
              .join(' · '),
            source: 'ip_approximate',
            provider: lookup.attribution,
            lat: lookup.geoIp.latitude,
            lng: lookup.geoIp.longitude,
            timestamp: lookup.timestamp,
            verificationStatus: 'approximate',
            freshnessStatus: 'current',
            consentStatus: 'authorized',
            metadata: {
              ip: lookup.resolvedIp,
              resolvedHost: lookup.resolvedHost,
              isp_org: lookup.geoIp.org ?? lookup.geoIp.isp,
            },
          });
        }
      }

      if (
        includeOperatorNetworkIp &&
        myIpTelemetry?.geoIp &&
        typeof myIpTelemetry.geoIp.latitude === 'number' &&
        typeof myIpTelemetry.geoIp.longitude === 'number'
      ) {
        const place = [myIpTelemetry.geoIp.city, myIpTelemetry.geoIp.region, myIpTelemetry.geoIp.country]
          .filter(Boolean)
          .join(', ');
        pushUnique({
          id: `operator-ip-${myIpTelemetry.ip}`,
          title: `Operator Network IP: ${myIpTelemetry.ip}`,
          subtitle: `${place || 'Authorized Gateway'} · ${myIpTelemetry.geoIp.org || myIpTelemetry.geoIp.isp || 'Public ISP'}`,
          source: 'ip_approximate',
          provider: 'Authorized Operator Network Telemetry (FindMe Backend)',
          lat: myIpTelemetry.geoIp.latitude,
          lng: myIpTelemetry.geoIp.longitude,
          timestamp: myIpTelemetry.checkedAt,
          verificationStatus: 'approximate',
          freshnessStatus: 'current',
          consentStatus: 'authorized',
          metadata: {
            ip: myIpTelemetry.ip,
            isp_org: myIpTelemetry.geoIp.org ?? myIpTelemetry.geoIp.isp,
          },
        });
      }
    }

    // 3. Authorized Live Operator GPS Sessions (UnifiedGeospatialMap handles local live device GPS pin)

    for (const s of sessions) {
      pushUnique({
        id: `session-${s.sessionId}`,
        title: s.displayName || 'Authorized GPS Unit',
        subtitle: `Consent-Verified Share · Accuracy ±${s.accuracyMeters ?? 15}m`,
        source: 'user_share',
        provider: 'FindMe Authorized Sharing Session',
        lat: s.lat,
        lng: s.lng,
        accuracyMeters: s.accuracyMeters,
        timestamp: s.capturedAt,
        verificationStatus: 'verified',
        freshnessStatus: s.status === 'live' ? 'current' : 'stale',
        consentStatus: 'authorized',
      });
    }

    // 4. Public Environment Layers (USGS, NASA EONET, NOAA, OpenSky, OSM Cameras, CelesTrak)
    if (showPublicEnvironment && bundle) {
      if (bundle.weatherTelemetry) {
        pushUnique({
          id: `meteo-${bundle.weatherTelemetry.lat.toFixed(2)}-${bundle.weatherTelemetry.lng.toFixed(2)}`,
          title: `Weather: ${bundle.weatherTelemetry.temperatureC}°C · ${bundle.weatherTelemetry.weatherDesc}`,
          subtitle: `US AQI ${bundle.weatherTelemetry.aqi} · Wind ${bundle.weatherTelemetry.windSpeedKmh} km/h · Humidity ${bundle.weatherTelemetry.humidityPercent}%`,
          source: 'weather_meteo',
          provider: 'Open-Meteo Public Atmospheric & Air Quality API',
          lat: bundle.weatherTelemetry.lat,
          lng: bundle.weatherTelemetry.lng,
          timestamp: bundle.weatherTelemetry.timestamp,
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
        });
      }

      for (const eq of bundle.earthquakes.slice(0, 35)) {
        pushUnique({
          id: `eq-${eq.id}`,
          title: `M${eq.mag.toFixed(1)} Earthquake`,
          subtitle: `${eq.place} · Depth ${eq.depthKm} km${eq.tsunami ? ' · TSUNAMI' : ''}`,
          source: 'earthquake_usgs',
          provider: 'USGS Earthquake Hazards Program (Public GeoJSON)',
          lat: eq.lat,
          lng: eq.lng,
          timestamp: eq.time,
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
          metadata: {url: eq.url},
        });
      }

      for (const hz of bundle.hazards.slice(0, 30)) {
        pushUnique({
          id: `hz-${hz.id}`,
          title: hz.title,
          subtitle: `${hz.category} · NASA EONET Open Observatory`,
          source: 'hazard_eonet',
          provider: `NASA EONET Public Feed (${hz.source})`,
          lat: hz.lat,
          lng: hz.lng,
          timestamp: hz.date,
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
          metadata: {url: hz.url},
        });
      }

      for (const w of bundle.weatherAlerts.slice(0, 20)) {
        pushUnique({
          id: `wx-${w.id}`,
          title: `${w.severity} Alert: ${w.event}`,
          subtitle: w.areaDesc,
          source: 'weather_noaa',
          provider: 'NOAA National Weather Service (Public)',
          lat: w.lat,
          lng: w.lng,
          timestamp: w.effective,
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
        });
      }

      for (const ac of bundle.aircraft.slice(0, 15)) {
        pushUnique({
          id: `ac-${ac.icao24}`,
          title: `Flight ${ac.callsign}`,
          subtitle: `${ac.originCountry} · ${ac.distanceKm} km away${ac.altitudeMeters ? ` · ${ac.altitudeMeters}m` : ''}`,
          source: 'aviation_adsb',
          provider: ac.source,
          lat: ac.lat,
          lng: ac.lng,
          altitudeMeters: ac.altitudeMeters,
          headingDeg: ac.headingDeg,
          speedMps: ac.velocityMs,
          timestamp: bundle.timestamp,
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
        });
      }

      for (const cam of bundle.cameras.slice(0, 20)) {
        pushUnique({
          id: `cam-${cam.id}`,
          title: cam.title,
          subtitle: `${cam.cameraType.toUpperCase()} · ${cam.distanceKm} km`,
          source: 'camera_public',
          provider: cam.source,
          lat: cam.lat,
          lng: cam.lng,
          timestamp: bundle.timestamp,
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
          metadata: {url: cam.streamOrSourceUrl},
        });
      }

      for (const sat of bundle.satellites.slice(0, 6)) {
        pushUnique({
          id: `sat-${sat.noradId}`,
          title: `Satellite ${sat.name}`,
          subtitle: `${sat.category} · El ${sat.elevationDeg}° · Alt ${sat.altitudeKm} km`,
          source: 'satellite_pass',
          provider: sat.source,
          lat: sat.lat,
          lng: sat.lng,
          altitudeMeters: Math.round(sat.altitudeKm * 1000),
          timestamp: bundle.timestamp,
          verificationStatus: 'verified',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
        });
      }
    }

    return list;
  }, [
    activeResult,
    showAuthorizedIpGeo,
    manualIpResults,
    includeOperatorNetworkIp,
    myIpTelemetry,
    localGps,
    isSharingLive,
    authSession,
    sessions,
    showPublicEnvironment,
    bundle,
    extraMarkers,
  ]);

  const featuredIpResult = manualIpResults[0] ?? null;

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Globe className="w-5 h-5 text-blue-600 dark:text-blue-400" />
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Open-Source Geospatial Map &amp; 24/7 Inbuilt IP Geolocator
              </h2>
              <span className="font-mono text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                Key-Free OSS Engine (Leaflet + OSM)
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-3xl">
              Autonomous 24/7 open-source mapping engine combining secure backend IP geolocation, active social profile locations, and public environment feeds with per-layer controls, timestamps, and public source attribution.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {onOpenVisualGeo && (
              <button
                type="button"
                onClick={onOpenVisualGeo}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border border-teal-500/40 bg-teal-500/10 text-teal-700 dark:text-teal-300 hover:bg-teal-500/20 transition-colors whitespace-nowrap shrink-0"
              >
                <Video className="w-3.5 h-3.5" />
                <span>Video &amp; Visual Geo</span>
              </button>
            )}

            <button
              type="button"
              onClick={handleToggleLiveSharing}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap ${
                isSharingLive
                  ? 'border-emerald-500/40 bg-emerald-600 text-white hover:bg-emerald-700'
                  : 'border-blue-500/40 bg-blue-600/10 text-blue-700 dark:text-blue-300 hover:bg-blue-600/20'
              }`}
            >
              <Navigation className="w-3.5 h-3.5" />
              <span>{isSharingLive ? 'Live GPS: ON' : 'Use My Live GPS'}</span>
            </button>

            <button
              type="button"
              onClick={() => setAutoRefresh((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold rounded-lg border transition-colors whitespace-nowrap ${
                autoRefresh
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              <Radio className="w-3.5 h-3.5" />
              <span>{autoRefresh ? '24/7 Live Sync: 30s' : 'Auto-Sync Paused'}</span>
            </button>

            <button
              type="button"
              disabled={loading}
              onClick={() => void fetchPublicEnvironment(sectorCoords.lat, sectorCoords.lng)}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>{loading ? 'Syncing Feeds…' : 'Sync Public Feeds'}</span>
            </button>
          </div>
        </div>

        {/* 24/7 Live Device GPS + Real Network IP Telemetry Strip */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <MapPin className="w-3.5 h-3.5 text-emerald-500" />
                <span>Your Live Device GPS</span>
              </div>
              {localGps && isSharingLive ? (
                <div className="mt-0.5 font-mono font-semibold text-emerald-700 dark:text-emerald-400 truncate tabular-nums">
                  {localGps.lat.toFixed(5)}, {localGps.lng.toFixed(5)} (±{localGps.accuracy ?? 15}m)
                </div>
              ) : (
                <div className="mt-0.5 text-slate-600 dark:text-slate-400">
                  Click &ldquo;Use My Live GPS&rdquo; to lock exact device coordinates on the map.
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={handleToggleLiveSharing}
              className="px-2.5 py-1 rounded border border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 font-semibold whitespace-nowrap shrink-0 hover:bg-emerald-500/20"
            >
              {isSharingLive ? 'Stop GPS' : 'Locate Me'}
            </button>
          </div>

          <div className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400 flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 text-indigo-500" />
                <span>
                  Your Authorized Public IP ({myIpTelemetry?.observationSource || 'Detecting…'})
                </span>
              </div>
              {myIpTelemetry?.geoIp ? (
                <div className="mt-0.5 font-mono text-slate-900 dark:text-slate-100 truncate tabular-nums">
                  <span className="font-bold text-indigo-600 dark:text-indigo-400">{myIpTelemetry.ip}</span>
                  {' · '}
                  {[myIpTelemetry.geoIp.city, myIpTelemetry.geoIp.country].filter(Boolean).join(', ') || 'Public Network'}
                  {myIpTelemetry.geoIp.isp ? ` (${myIpTelemetry.geoIp.isp})` : ''}
                </div>
              ) : (
                <div className="mt-0.5 text-slate-500 dark:text-slate-400">
                  {loadingMyIp ? 'Querying secure backend IP geolocator…' : 'Syncing public network IP…'}
                </div>
              )}
            </div>
            {onRefreshMyIp && (
              <button
                type="button"
                disabled={loadingMyIp}
                onClick={onRefreshMyIp}
                className="px-2.5 py-1 rounded border border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300 font-semibold whitespace-nowrap shrink-0 hover:bg-indigo-500/20 disabled:opacity-50"
              >
                {loadingMyIp ? 'Checking…' : 'Refresh IP'}
              </button>
            )}
          </div>
        </div>

        {/* Secure 24/7 Backend IP Geolocator Input & Layer Option Toggles */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 pt-3 border-t border-slate-200 dark:border-slate-800">
          <form onSubmit={handleRunIpGeolocator} className="xl:col-span-7 flex flex-col sm:flex-row gap-2">
            <div className="relative flex-1">
              <Server className="w-4 h-4 text-indigo-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={ipQueryInput}
                onChange={(e) => setIpQueryInput(e.target.value)}
                placeholder="Secure IP Lookup: Enter public IP, domain, or social URL (e.g. 1.1.1.1, github.com)..."
                className="w-full pl-9 pr-3 py-2 text-xs font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-hidden focus:border-blue-500"
              />
            </div>
            <button
              type="submit"
              disabled={ipLookupLoading || !ipQueryInput.trim()}
              className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold rounded-lg bg-indigo-600 text-white hover:bg-indigo-700 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Search className="w-3.5 h-3.5" />
              <span>{ipLookupLoading ? 'Geolocating…' : 'Geolocate IP'}</span>
            </button>
          </form>

          <div className="xl:col-span-5 flex flex-wrap items-center xl:justify-end gap-2 text-xs">
            <button
              type="button"
              onClick={() => setShowAuthorizedIpGeo((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-medium transition-colors whitespace-nowrap ${
                showAuthorizedIpGeo
                  ? 'border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400'
              }`}
            >
              {showAuthorizedIpGeo ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
              <span>Authorized IP Geo</span>
            </button>

            <button
              type="button"
              onClick={() => setShowPublicEnvironment((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-medium transition-colors whitespace-nowrap ${
                showPublicEnvironment
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400'
              }`}
            >
              {showPublicEnvironment ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
              <span>Public Environment</span>
            </button>

            {myIpTelemetry?.geoIp && (
              <button
                type="button"
                onClick={() => setIncludeOperatorNetworkIp((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-medium transition-colors whitespace-nowrap ${
                  includeOperatorNetworkIp
                    ? 'border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300'
                    : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Operator IP</span>
              </button>
            )}
          </div>
        </div>

        {ipLookupError && (
          <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{ipLookupError}</span>
          </div>
        )}

        {/* Latest Manual Secure IP Lookup Result Card */}
        {featuredIpResult && (
          <div className="p-4 rounded-xl border border-indigo-200 dark:border-indigo-900/60 bg-indigo-50/40 dark:bg-indigo-950/20 text-xs space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Server className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                <span className="font-mono font-bold text-sm text-slate-900 dark:text-slate-100">
                  {featuredIpResult.resolvedIp}
                </span>
                {featuredIpResult.resolvedHost && (
                  <span className="font-mono text-slate-600 dark:text-slate-300">
                    ({featuredIpResult.resolvedHost})
                  </span>
                )}
              </div>
              <div className="flex items-center gap-2">
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                  Updated: {formatUtcShort(featuredIpResult.timestamp)}
                </span>
                <button
                  type="button"
                  onClick={() =>
                    onPinObservable({
                      value: featuredIpResult.resolvedIp,
                      type: 'ip',
                      relation: 'Secure Backend IP Geolocation',
                      sourceTarget: featuredIpResult.query,
                      sourceAttribution: featuredIpResult.attribution,
                      note: [
                        featuredIpResult.geoIp.city,
                        featuredIpResult.geoIp.country,
                        featuredIpResult.geoIp.org ?? featuredIpResult.geoIp.isp,
                      ]
                        .filter(Boolean)
                        .join(' · '),
                    })
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-indigo-300 dark:border-indigo-700 bg-white dark:bg-slate-900 text-indigo-700 dark:text-indigo-300 font-semibold"
                >
                  {pinnedValues.has(featuredIpResult.resolvedIp) ? (
                    <Check className="w-3 h-3" />
                  ) : (
                    <Bookmark className="w-3 h-3" />
                  )}
                  <span>{pinnedValues.has(featuredIpResult.resolvedIp) ? 'Saved' : 'Save IP'}</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
              <div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Location</div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {[
                    featuredIpResult.geoIp.city,
                    featuredIpResult.geoIp.region,
                    featuredIpResult.geoIp.country,
                  ]
                    .filter(Boolean)
                    .join(', ') || 'Public Network'}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Network / ISP</div>
                <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {featuredIpResult.geoIp.org || featuredIpResult.geoIp.isp || 'Public ASN'}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Coordinates</div>
                <div className="font-mono font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
                  {featuredIpResult.geoIp.latitude !== undefined &&
                  featuredIpResult.geoIp.longitude !== undefined
                    ? `${featuredIpResult.geoIp.latitude.toFixed(5)}, ${featuredIpResult.geoIp.longitude.toFixed(5)}`
                    : 'Unavailable'}
                </div>
              </div>
              <div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Source Attribution</div>
                <div className="text-slate-700 dark:text-slate-300 truncate" title={featuredIpResult.attribution}>
                  {featuredIpResult.attribution}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Active Target Auto-Correlated Social + IP Summary */}
        {activeResult && (activeResult.geoIp || foundSocialAccounts.length > 0 || (activeResult.profileLocations?.length ?? 0) > 0) && (
          <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 text-xs space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                <Crosshair className="w-4 h-4 text-blue-600 dark:text-blue-400" />
                <span>
                  Active Target Auto-Sync: {activeResult.target} ({activeResult.detectedType.toUpperCase()})
                </span>
              </div>
              <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                Updated: {formatUtcShort(activeResult.timestamp)}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div className="p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Auto-Resolved IP &amp; Host</div>
                {activeResult.geoIp ? (
                  <div className="mt-0.5 space-y-0.5">
                    <div className="font-mono font-bold text-indigo-700 dark:text-indigo-300">
                      {activeResult.geoIp.ip}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-300 truncate">
                      {activeResult.geoIp.resolvedHost
                        ? `${activeResult.geoIp.resolvedHost} · `
                        : ''}
                      {[activeResult.geoIp.city, activeResult.geoIp.country].filter(Boolean).join(', ') ||
                        'Public Routing Infrastructure'}
                    </div>
                  </div>
                ) : (
                  <div className="mt-0.5 text-slate-500 dark:text-slate-400">
                    No public host IP bound yet
                  </div>
                )}
              </div>

              <div className="p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Public Social Profiles Found</div>
                <div className="mt-0.5 font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  {foundSocialAccounts.length} verified platform{foundSocialAccounts.length === 1 ? '' : 's'}
                </div>
                {foundSocialAccounts.length > 0 && (
                  <div className="mt-0.5 text-[11px] text-slate-600 dark:text-slate-300 truncate">
                    {foundSocialAccounts
                      .slice(0, 4)
                      .map((a) => a.platform)
                      .join(', ')}
                  </div>
                )}
              </div>

              <div className="p-2.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <div className="text-[11px] text-slate-500 dark:text-slate-400">Public Locations Enabled</div>
                <div className="mt-0.5 font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  {activeResult.profileLocations?.length ?? 0} location clue
                  {(activeResult.profileLocations?.length ?? 0) === 1 ? '' : 's'}
                </div>
                {activeResult.profileLocations?.[0] && (
                  <div className="mt-0.5 text-[11px] text-emerald-700 dark:text-emerald-400 truncate">
                    {activeResult.profileLocations[0].locationText} ({activeResult.profileLocations[0].source})
                  </div>
                )}
              </div>
            </div>

            {onPivotTarget && activeResult.geoIp?.ip && (
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => onPivotTarget(activeResult.geoIp!.ip, 'ip')}
                  className="px-2.5 py-1 rounded border border-indigo-300 dark:border-indigo-700 bg-white dark:bg-slate-900 text-[11px] font-semibold text-indigo-700 dark:text-indigo-300 hover:bg-indigo-50 dark:hover:bg-indigo-950/30"
                >
                  Inspect Full IP Dossier ({activeResult.geoIp.ip})
                </button>
              </div>
            )}
          </div>
        )}

        {/* Open-Meteo Telemetry Bar */}
        {bundle?.weatherTelemetry && (
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-6 gap-2.5 pt-1 text-xs">
            <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
              <div className="text-[10px] font-mono text-slate-500 uppercase">Sector Focus</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                {sectorCoords.label}
              </div>
              <div className="font-mono text-[10px] text-slate-500 tabular-nums">
                {sectorCoords.lat.toFixed(3)}, {sectorCoords.lng.toFixed(3)}
              </div>
            </div>

            <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
              <div className="text-[10px] font-mono text-slate-500 uppercase flex items-center gap-1">
                <CloudSun className="w-3 h-3 text-blue-500" /> Weather (Open-Meteo)
              </div>
              <div className="font-mono font-bold text-slate-900 dark:text-slate-100 text-sm tabular-nums">
                {bundle.weatherTelemetry.temperatureC}°C · {bundle.weatherTelemetry.weatherDesc}
              </div>
            </div>

            <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
              <div className="text-[10px] font-mono text-slate-500 uppercase flex items-center gap-1">
                <Wind className="w-3 h-3 text-cyan-500" /> Wind &amp; Air
              </div>
              <div className="font-mono font-bold text-slate-900 dark:text-slate-100 text-sm tabular-nums">
                {bundle.weatherTelemetry.windSpeedKmh} km/h · AQI {bundle.weatherTelemetry.aqi}
              </div>
            </div>

            <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
              <div className="text-[10px] font-mono text-slate-500 uppercase flex items-center gap-1">
                <Activity className="w-3 h-3 text-orange-500" /> Seismic (USGS)
              </div>
              <div className="font-mono font-bold text-slate-900 dark:text-slate-100 text-sm tabular-nums">
                {bundle.earthquakes.length} Events
              </div>
            </div>

            <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
              <div className="text-[10px] font-mono text-slate-500 uppercase flex items-center gap-1">
                <Flame className="w-3 h-3 text-red-500" /> Hazards (NASA)
              </div>
              <div className="font-mono font-bold text-slate-900 dark:text-slate-100 text-sm tabular-nums">
                {bundle.hazards.length} Open
              </div>
            </div>

            <div className="p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/50">
              <div className="text-[10px] font-mono text-slate-500 uppercase flex items-center gap-1">
                <Plane className="w-3 h-3 text-sky-500" /> Air &amp; Cameras
              </div>
              <div className="font-mono font-bold text-slate-900 dark:text-slate-100 text-sm tabular-nums">
                {bundle.aircraft.length} Air · {bundle.cameras.length} Cam
              </div>
            </div>
          </div>
        )}
      </section>

      {error && (
        <div className="p-4 rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 text-xs text-red-700 dark:text-red-300 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Primary Open-Source Leaflet Map Workspace */}
      <UnifiedGeospatialMap
        markers={mapMarkers}
        zoom={
          localGps && isSharingLive
            ? 14
            : activeResult?.profileLocations?.some((l) => typeof l.latitude === 'number') ||
                manualIpResults.length > 0 ||
                myIpTelemetry?.geoIp ||
                activeResult?.geoIp
              ? 11
              : 4
        }
        center={[sectorCoords.lat, sectorCoords.lng]}
        heightClass="h-[520px]"
        isDark={isDark}
        caption={`Sector: ${sectorCoords.label} · Last Sync: ${formatUtcShort(lastUpdatedAt ?? undefined)}`}
        showLiveGpsController={false}
        authSession={authSession}
        externalGpsActive={isSharingLive}
        onGpsActiveChange={(active) => {
          setIsSharingLive(active);
          if (active) setSharingConsent(true);
        }}
        onLiveGpsChange={setLocalGps}
        onPinObservable={onPinObservable}
        pinnedValues={pinnedValues}
        focusRequest={focusRequest}
      />

      {/* Consent-Based Device GPS Sharing + Source Health & Attribution */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Navigation className="w-4 h-4 text-emerald-500" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Authorized Device GPS Sessions
              </h3>
            </div>
            <span className="font-mono text-[11px] font-semibold text-emerald-700 dark:text-emerald-400 tabular-nums">
              {sessions.length} Active
            </span>
          </div>

          <div className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-3 text-xs">
            <div className="flex items-start gap-2">
              <input
                type="checkbox"
                id="opengeo-gps-consent"
                checked={sharingConsent}
                onChange={(e) => {
                  setSharingConsent(e.target.checked);
                  if (!e.target.checked && isSharingLive) {
                    handleToggleLiveSharing();
                  }
                }}
                className="mt-0.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
              />
              <label
                htmlFor="opengeo-gps-consent"
                className="text-slate-600 dark:text-slate-300 cursor-pointer leading-relaxed"
              >
                I explicitly authorize sharing my browser GPS coordinates with FindMe. Device sharing is revocable at any instant.
              </label>
            </div>

            <button
              type="button"
              onClick={handleToggleLiveSharing}
              className={`w-full py-2 px-4 rounded-lg font-semibold text-xs flex items-center justify-center gap-2 transition-colors ${
                isSharingLive
                  ? 'bg-red-600 hover:bg-red-700 text-white'
                  : 'bg-emerald-600 hover:bg-emerald-700 text-white'
              }`}
            >
              {isSharingLive ? (
                <>
                  <StopCircle className="w-4 h-4" />
                  <span>Stop &amp; Revoke Live GPS Session</span>
                </>
              ) : (
                <>
                  <ShieldCheck className="w-4 h-4" />
                  <span>Authorize Live GPS Broadcast</span>
                </>
              )}
            </button>

            {localGps && isSharingLive && (
              <div className="text-[11px] font-mono text-emerald-700 dark:text-emerald-400 flex items-center justify-between pt-1 tabular-nums">
                <span>
                  Lock: {localGps.lat.toFixed(5)}, {localGps.lng.toFixed(5)} (±{localGps.accuracy}m)
                </span>
                <span>Updated {formatUtcShort(localGps.updatedAt)}</span>
              </div>
            )}
          </div>

          {sessions.length > 0 && (
            <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg bg-slate-50/40 dark:bg-slate-950/30">
              {sessions.map((s, idx) => (
                <div
                  key={`${s.sessionId}-${s.userId}-${idx}`}
                  className="p-3 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                      {s.displayName}
                    </div>
                    <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                      {s.lat.toFixed(5)}, {s.lng.toFixed(5)} · {s.status.toUpperCase()} ·{' '}
                      {formatUtcShort(s.capturedAt)}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Public Source Health & Attribution Registry */}
        <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-blue-500" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Public Environment &amp; Geospatial Source Attributions
              </h3>
            </div>
            <span className="font-mono text-[11px] text-slate-500 tabular-nums">
              {bundle?.sourceStatuses.length ?? 0} Public Feeds
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
            {(bundle?.sourceStatuses ?? []).map((src) => (
              <div
                key={src.source_id}
                className="p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {src.name}
                  </span>
                  <span
                    className={`font-mono text-[10px] font-semibold uppercase ${
                      src.status === 'online'
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : src.status === 'degraded'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-red-600 dark:text-red-400'
                    }`}
                  >
                    {src.status === 'online' ? (
                      <CheckCircle2 className="w-3.5 h-3.5 inline mr-0.5" />
                    ) : null}
                    {src.status}
                  </span>
                </div>
                <div className="text-[11px] text-slate-600 dark:text-slate-400 truncate" title={src.message}>
                  {src.message}
                </div>
                <div className="flex items-center justify-between font-mono text-[10px] text-slate-500 tabular-nums">
                  <span>{src.record_count} records</span>
                  <span>Checked {formatUtcShort(src.last_check)}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>

      <SolarChronoPanel
        initialLat={activeResult?.geoIp?.latitude ?? myIpTelemetry?.geoIp?.latitude ?? -1.2921}
        initialLng={activeResult?.geoIp?.longitude ?? myIpTelemetry?.geoIp?.longitude ?? 36.8219}
      />
    </div>
  );
};
