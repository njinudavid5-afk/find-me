import * as satellite from 'satellite.js';
import type {OMMJsonObject} from 'satellite.js';
import type {GoogleGenAI} from '@google/genai';
import type {
  EarthquakeRecord,
  GeoEngineSourceStatus,
  GeoOverwatchReport,
  HazardEventRecord,
  InvestigationResult,
  NearbyAircraftSignal,
  NearbyCameraSignal,
  OverheadSatelliteSignal,
  PublicEnvironmentBundle,
  SevereWeatherAlertRecord,
  WeatherTelemetry,
} from '../src/types/osint.ts';

interface CachedOmmEntry {
  omm: OMMJsonObject;
  category: OverheadSatelliteSignal['category'];
}

let ommCatalogCache: {
  fetchedAt: number;
  entries: CachedOmmEntry[];
} | null = null;

const OMM_CACHE_TTL_MS = 20 * 60 * 1000;
const OSM_CAMERA_CACHE_TTL_MS = 5 * 60 * 1000;
const OVERPASS_TIMEOUT_MS = 2800;
const OPENSKY_TIMEOUT_MS = 4500;

const osmCameraCache = new Map<string, {fetchedAt: number; cameras: NearbyCameraSignal[]}>();

function toRadians(deg: number): number {
  return (deg * Math.PI) / 180;
}

function haversineKm(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const R = 6371;
  const dLat = toRadians(lat2 - lat1);
  const dLng = toRadians(lng2 - lng1);
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(toRadians(lat1)) * Math.cos(toRadians(lat2)) * Math.sin(dLng / 2) ** 2;
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return R * c;
}

function computeBearingDeg(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const phi1 = toRadians(lat1);
  const phi2 = toRadians(lat2);
  const dLambda = toRadians(lng2 - lng1);
  const y = Math.sin(dLambda) * Math.cos(phi2);
  const x =
    Math.cos(phi1) * Math.sin(phi2) -
    Math.sin(phi1) * Math.cos(phi2) * Math.cos(dLambda);
  const brng = (Math.atan2(y, x) * 180) / Math.PI;
  return (brng + 360) % 360;
}

function computeElevationFromGroundKm(
  targetLat: number,
  targetLng: number,
  satLat: number,
  satLng: number,
  altitudeKm: number
): number {
  const Re = 6371;
  const rs = Re + Math.max(100, altitudeKm);
  const d = haversineKm(targetLat, targetLng, satLat, satLng);
  const centralAngle = Math.min(Math.PI, d / Re);
  const cosGamma = Math.cos(centralAngle);
  const sinGamma = Math.sin(centralAngle);
  if (sinGamma < 1e-6) return 90;
  const elRad = Math.atan2(cosGamma - Re / rs, sinGamma);
  return (elRad * 180) / Math.PI;
}

function computeFootprintRadiusKm(altitudeKm: number): number {
  const Re = 6371;
  const ratio = Re / (Re + Math.max(100, altitudeKm));
  return Math.round(Math.acos(Math.min(1, Math.max(-1, ratio))) * Re);
}

function classifySatelliteCategory(
  name: string,
  fallback: OverheadSatelliteSignal['category']
): OverheadSatelliteSignal['category'] {
  const upper = name.toUpperCase();
  if (/(ISS|ZARYA|CSS|TIANHE|TIANGONG)/i.test(upper)) return 'Station';
  if (/(NOAA|METOP|GOES|HIMAWARI|METEOSAT|FENGYUN|SUOMI)/i.test(upper)) return 'Weather';
  if (/(LANDSAT|SENTINEL|TERRA|AQUA|SPOT|WORLDVIEW|PLEIADES|CAPELLA|ICEYE|PLANET|SKYSAT|EROS|ALOS|CBERS)/i.test(upper)) {
    return 'EO Imaging';
  }
  return fallback;
}

async function fetchCelesTrakGroup(
  group: string,
  category: OverheadSatelliteSignal['category']
): Promise<CachedOmmEntry[]> {
  try {
    const res = await fetch(
      `https://celestrak.org/NORAD/elements/gp.php?GROUP=${encodeURIComponent(group)}&FORMAT=json`,
      {
        headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
        signal: AbortSignal.timeout(5500),
      }
    );
    if (!res.ok) return [];
    const rows = (await res.json()) as OMMJsonObject[];
    if (!Array.isArray(rows)) return [];
    return rows
      .filter((r) => r && r.OBJECT_NAME && r.NORAD_CAT_ID && r.EPOCH && r.MEAN_MOTION)
      .slice(0, 120)
      .map((omm) => ({
        omm,
        category: classifySatelliteCategory(String(omm.OBJECT_NAME), category),
      }));
  } catch {
    return [];
  }
}

async function getActiveOmmCatalog(): Promise<CachedOmmEntry[]> {
  if (ommCatalogCache && Date.now() - ommCatalogCache.fetchedAt < OMM_CACHE_TTL_MS) {
    return ommCatalogCache.entries;
  }

  const [stations, resource, weather] = await Promise.all([
    fetchCelesTrakGroup('stations', 'Station'),
    fetchCelesTrakGroup('resource', 'EO Imaging'),
    fetchCelesTrakGroup('weather', 'Weather'),
  ]);

  const seenNorad = new Set<number>();
  const combined: CachedOmmEntry[] = [];
  for (const item of [...stations, ...resource, ...weather]) {
    const id = Number(item.omm.NORAD_CAT_ID);
    if (!Number.isFinite(id) || seenNorad.has(id)) continue;
    seenNorad.add(id);
    combined.push(item);
  }

  if (combined.length > 0) {
    ommCatalogCache = {
      fetchedAt: Date.now(),
      entries: combined,
    };
  }
  return combined;
}

async function trackSatellitesOverTarget(
  lat: number,
  lng: number,
  warnings: string[]
): Promise<OverheadSatelliteSignal[]> {
  const now = new Date();
  const gmst = satellite.gstime(now);
  const observerGd = {
    longitude: satellite.degreesToRadians(lng),
    latitude: satellite.degreesToRadians(lat),
    height: 0.05,
  };

  const results: OverheadSatelliteSignal[] = [];
  const seenNorad = new Set<number>();

  // 1. Real-time ISS telemetry via WhereTheISS.at (zero-key reliable live telemetry)
  try {
    const issRes = await fetch('https://api.wheretheiss.at/v1/satellites/25544', {
      headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
      signal: AbortSignal.timeout(4000),
    });
    if (issRes.ok) {
      const iss = (await issRes.json()) as {
        id?: number;
        name?: string;
        latitude?: number;
        longitude?: number;
        altitude?: number;
        velocity?: number;
      };
      if (
        typeof iss.latitude === 'number' &&
        typeof iss.longitude === 'number' &&
        typeof iss.altitude === 'number'
      ) {
        const issLat = iss.latitude;
        const issLng = iss.longitude;
        const altKm = iss.altitude;
        const velKms = typeof iss.velocity === 'number' ? iss.velocity / 3600 : 7.66;
        const groundRangeKm = haversineKm(lat, lng, issLat, issLng);
        const elevationDeg = computeElevationFromGroundKm(lat, lng, issLat, issLng, altKm);
        const azimuthDeg = computeBearingDeg(lat, lng, issLat, issLng);
        const overheadStatus: OverheadSatelliteSignal['overheadStatus'] =
          elevationDeg >= 20 ? 'directly_overhead' : elevationDeg >= 0 ? 'in_horizon' : 'approaching';

        seenNorad.add(25544);
        results.push({
          noradId: 25544,
          name: 'ISS (ZARYA)',
          category: 'Station',
          lat: issLat,
          lng: issLng,
          altitudeKm: Math.round(altKm * 10) / 10,
          velocityKms: Math.round(velKms * 100) / 100,
          elevationDeg: Math.round(elevationDeg * 10) / 10,
          azimuthDeg: Math.round(azimuthDeg),
          groundRangeKm: Math.round(groundRangeKm),
          overheadStatus,
          footprintRadiusKm: computeFootprintRadiusKm(altKm),
          source: 'WhereTheISS Live Ephemeris',
        });
      }
    }
  } catch {
    // Non-fatal; CelesTrak OMM propagation still computes ISS
  }

  // 2. CelesTrak GP/OMM catalog + SGP4 orbital propagation
  const catalog = await getActiveOmmCatalog();
  if (catalog.length === 0 && results.length === 0) {
    warnings.push('Live orbital TLE feed (CelesTrak) temporarily unreachable.');
    return results;
  }

  const propagatedCandidates: OverheadSatelliteSignal[] = [];
  for (const entry of catalog) {
    const noradId = Number(entry.omm.NORAD_CAT_ID);
    if (!Number.isFinite(noradId) || seenNorad.has(noradId)) continue;

    try {
      const satrec = satellite.json2satrec(entry.omm);
      const pv = satellite.propagate(satrec, now);
      if (!pv || !pv.position || !pv.velocity) continue;

      const posGd = satellite.eciToGeodetic(pv.position, gmst);
      const posEcf = satellite.eciToEcf(pv.position, gmst);
      const look = satellite.ecfToLookAngles(observerGd, posEcf);

      const satLat = satellite.degreesLat(posGd.latitude);
      const satLng = satellite.degreesLong(posGd.longitude);
      const altKm = posGd.height;
      if (!Number.isFinite(satLat) || !Number.isFinite(satLng) || !Number.isFinite(altKm) || altKm < 120) {
        continue;
      }

      const elevationDeg = satellite.radiansToDegrees(look.elevation);
      const azimuthDeg = (satellite.radiansToDegrees(look.azimuth) + 360) % 360;
      const velocityKms = Math.hypot(pv.velocity.x, pv.velocity.y, pv.velocity.z);
      const groundRangeKm = haversineKm(lat, lng, satLat, satLng);
      const overheadStatus: OverheadSatelliteSignal['overheadStatus'] =
        elevationDeg >= 20
          ? 'directly_overhead'
          : elevationDeg >= 0
            ? 'in_horizon'
            : 'approaching';

      propagatedCandidates.push({
        noradId,
        name: String(entry.omm.OBJECT_NAME).trim(),
        category: entry.category,
        lat: Math.round(satLat * 10000) / 10000,
        lng: Math.round(satLng * 10000) / 10000,
        altitudeKm: Math.round(altKm * 10) / 10,
        velocityKms: Math.round(velocityKms * 100) / 100,
        elevationDeg: Math.round(elevationDeg * 10) / 10,
        azimuthDeg: Math.round(azimuthDeg),
        groundRangeKm: Math.round(groundRangeKm),
        overheadStatus,
        footprintRadiusKm: computeFootprintRadiusKm(altKm),
        source: 'CelesTrak OMM · SGP4',
      });
    } catch {
      // Skip malformed OMM row
    }
  }

  // Sort by highest elevation first (closest to overhead pass)
  propagatedCandidates.sort((a, b) => b.elevationDeg - a.elevationDeg);

  // Keep all visible horizon satellites (elevation >= 0) plus closest approaching ones, capped cleanly
  const visible = propagatedCandidates.filter((s) => s.elevationDeg >= 0);
  const approaching = propagatedCandidates.filter((s) => s.elevationDeg < 0).slice(0, 4);
  const merged = [...results, ...visible.slice(0, 14), ...(visible.length < 6 ? approaching : [])];

  const deduped: OverheadSatelliteSignal[] = [];
  const usedIds = new Set<number>();
  for (const sat of merged) {
    if (usedIds.has(sat.noradId)) continue;
    usedIds.add(sat.noradId);
    deduped.push(sat);
  }

  return deduped.sort((a, b) => b.elevationDeg - a.elevationDeg).slice(0, 16);
}

interface OverpassNode {
  id: number;
  lat: number;
  lon: number;
  tags?: Record<string, string>;
}

function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&apos;|&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>');
}

function buildCameraSignalFromTags(
  id: string,
  centerLat: number,
  centerLng: number,
  nodeLat: number,
  nodeLng: number,
  tags: Record<string, string>,
  sourceLabel: string
): NearbyCameraSignal {
  const webcamUrl = tags['contact:webcam'] || tags['url:webcam'] || tags.website;
  const isWebcam = Boolean(tags['contact:webcam'] || tags['url:webcam']);
  const isTraffic =
    tags.highway === 'speed_camera' ||
    tags['surveillance:type'] === 'ALPR' ||
    tags['surveillance:zone'] === 'traffic' ||
    /traffic/i.test(tags.description || '');

  const cameraType: NearbyCameraSignal['cameraType'] = isWebcam
    ? 'webcam'
    : isTraffic
      ? 'traffic'
      : 'surveillance';

  const title =
    tags.name ||
    tags.description ||
    (cameraType === 'traffic'
      ? 'Traffic / Speed Enforcement Camera'
      : cameraType === 'webcam'
        ? 'Public City / Area Webcam'
        : tags['camera:type']
          ? `Public ${tags['camera:type']} Camera`
          : 'Public Surveillance Camera');

  const distKm = haversineKm(centerLat, centerLng, nodeLat, nodeLng);
  return {
    id,
    title,
    cameraType,
    lat: nodeLat,
    lng: nodeLng,
    distanceKm: Math.round(distKm * 100) / 100,
    operator: tags.operator || tags['surveillance:operator'] || tags.network || undefined,
    direction: tags['camera:direction'] || tags.direction || undefined,
    surveillanceZone: tags['surveillance:zone'] || tags['camera:type'] || undefined,
    mapUrl: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${nodeLat},${nodeLng}`)}`,
    streetViewUrl: `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${encodeURIComponent(`${nodeLat},${nodeLng}`)}`,
    streamOrSourceUrl:
      webcamUrl && /^https?:\/\//i.test(webcamUrl)
        ? webcamUrl
        : `https://www.openstreetmap.org/node/${id.replace(/^osm-/, '')}`,
    source: sourceLabel,
  };
}

async function fetchOsmMapBbox(
  centerLat: number,
  centerLng: number,
  dLat: number,
  dLng: number
): Promise<{cameras: NearbyCameraSignal[]; ok: boolean; status: number}> {
  const minLng = Math.max(-180, centerLng - dLng).toFixed(5);
  const minLat = Math.max(-85, centerLat - dLat).toFixed(5);
  const maxLng = Math.min(180, centerLng + dLng).toFixed(5);
  const maxLat = Math.min(85, centerLat + dLat).toFixed(5);

  try {
    const res = await fetch(
      `https://api.openstreetmap.org/api/0.6/map?bbox=${minLng},${minLat},${maxLng},${maxLat}`,
      {
        headers: {
          Accept: 'application/xml',
          'User-Agent': 'FindMe-OSINT-Workbench/1.0 (+https://localhost)',
        },
        signal: AbortSignal.timeout(7000),
      }
    );
    if (!res.ok) return {cameras: [], ok: false, status: res.status};
    const xml = await res.text();
    if (!xml.includes('<osm')) return {cameras: [], ok: false, status: res.status};

    const cameras: NearbyCameraSignal[] = [];
    const nodeRegex = /<node\b([^>]*)>([\s\S]*?)<\/node>/g;
    let match: RegExpExecArray | null;
    while ((match = nodeRegex.exec(xml)) !== null) {
      const attrs = match[1];
      const body = match[2];
      if (!/(surveillance|speed_camera|webcam)/i.test(body)) continue;

      const idMatch = attrs.match(/\bid=["'](\d+)["']/);
      const latMatch = attrs.match(/\blat=["']([+-]?\d+(?:\.\d+)?)["']/);
      const lonMatch = attrs.match(/\blon=["']([+-]?\d+(?:\.\d+)?)["']/);
      if (!idMatch || !latMatch || !lonMatch) continue;

      const tags: Record<string, string> = {};
      const tagRegex = /<tag\s+k=["']([^"']+)["']\s+v=["']([^"']*)["']\s*\/>/g;
      let tm: RegExpExecArray | null;
      while ((tm = tagRegex.exec(body)) !== null) {
        tags[decodeXmlEntities(tm[1])] = decodeXmlEntities(tm[2]);
      }

      const isCameraNode =
        tags.man_made === 'surveillance' ||
        tags.highway === 'speed_camera' ||
        Boolean(tags['contact:webcam']) ||
        Boolean(tags['url:webcam']);
      if (!isCameraNode) continue;

      const nodeLat = Number.parseFloat(latMatch[1]);
      const nodeLng = Number.parseFloat(lonMatch[1]);
      if (!Number.isFinite(nodeLat) || !Number.isFinite(nodeLng)) continue;

      cameras.push(
        buildCameraSignalFromTags(
          `osm-${idMatch[1]}`,
          centerLat,
          centerLng,
          nodeLat,
          nodeLng,
          tags,
          'OpenStreetMap Global Vector Feed'
        )
      );
    }

    cameras.sort((a, b) => a.distanceKm - b.distanceKm);
    return {cameras: cameras.slice(0, 40), ok: true, status: res.status};
  } catch {
    return {cameras: [], ok: false, status: 0};
  }
}

async function queryOsmMapApiCameras(
  lat: number,
  lng: number,
  radiusKm: number
): Promise<{cameras: NearbyCameraSignal[]; ok: boolean}> {
  const cacheKey = `${lat.toFixed(3)},${lng.toFixed(3)},${Math.round(radiusKm)}`;
  const cached = osmCameraCache.get(cacheKey);
  if (cached && Date.now() - cached.fetchedAt < OSM_CAMERA_CACHE_TTL_MS) {
    return {cameras: cached.cameras, ok: true};
  }

  const cosLat = Math.max(0.25, Math.cos(toRadians(lat)));
  const primaryDLat = Math.min(0.0085, Math.max(0.004, radiusKm / 111.32));
  const primaryDLng = Math.min(0.011, Math.max(0.005, radiusKm / (111.32 * cosLat)));

  let res = await fetchOsmMapBbox(lat, lng, primaryDLat, primaryDLng);
  if (res.status === 400) {
    // Ultra-dense metro core (e.g., Tokyo/NYC) exceeded 50k OSM nodes -> retry compact inner sector
    res = await fetchOsmMapBbox(lat, lng, primaryDLat * 0.52, primaryDLng * 0.52);
  }
  if (res.ok && res.cameras.length === 0 && radiusKm >= 5) {
    const wide = await fetchOsmMapBbox(lat, lng, primaryDLat * 1.45, primaryDLng * 1.45);
    if (wide.cameras.length > 0) {
      res = wide;
    }
  }

  if (res.ok && res.cameras.length > 0) {
    osmCameraCache.set(cacheKey, {fetchedAt: Date.now(), cameras: res.cameras});
  }
  return {cameras: res.cameras, ok: res.ok};
}

async function queryRegionalLiveCameras(
  lat: number,
  lng: number,
  radiusKm: number
): Promise<NearbyCameraSignal[]> {
  const results: NearbyCameraSignal[] = [];

  // Greater London Transport for London (TfL) Live JamCam Network
  if (lat >= 51.25 && lat <= 51.72 && lng >= -0.55 && lng <= 0.35) {
    try {
      const res = await fetch('https://api.tfl.gov.uk/Place/Type/JamCam', {
        headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
        signal: AbortSignal.timeout(4500),
      });
      if (res.ok) {
        const rows = (await res.json()) as Array<{
          id?: string;
          commonName?: string;
          lat?: number;
          lon?: number;
          additionalProperties?: Array<{key?: string; value?: string}>;
        }>;
        const maxDist = Math.max(radiusKm, 5);
        for (const row of rows) {
          if (typeof row.lat !== 'number' || typeof row.lon !== 'number') continue;
          const distKm = haversineKm(lat, lng, row.lat, row.lon);
          if (distKm > maxDist) continue;
          const videoProp = row.additionalProperties?.find((p) => p.key === 'videoUrl')?.value;
          const imageProp = row.additionalProperties?.find((p) => p.key === 'imageUrl')?.value;
          const streamUrl =
            (videoProp && /^https?:\/\//i.test(videoProp) ? videoProp : undefined) ||
            (imageProp && /^https?:\/\//i.test(imageProp) ? imageProp : undefined);
          results.push({
            id: `tfl-${row.id || `${row.lat.toFixed(4)}-${row.lon.toFixed(4)}`}`,
            title: row.commonName ? `TfL JamCam · ${row.commonName}` : 'TfL Live Traffic Camera',
            cameraType: 'traffic',
            lat: row.lat,
            lng: row.lon,
            distanceKm: Math.round(distKm * 100) / 100,
            operator: 'Transport for London (Live Feed)',
            mapUrl: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${row.lat},${row.lon}`)}`,
            streetViewUrl: `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${encodeURIComponent(`${row.lat},${row.lon}`)}`,
            streamOrSourceUrl: streamUrl || 'https://tfl.gov.uk/traffic/status/',
            source: 'TfL Live JamCam API',
          });
        }
      }
    } catch {
      // non-fatal
    }
  }

  // California Bay Area Caltrans District 4 Live Highway CCTV Feed
  if (lat >= 36.8 && lat <= 38.9 && lng >= -123.2 && lng <= -121.2) {
    try {
      const res = await fetch('https://cwwp2.dot.ca.gov/data/d4/cctv/cctvStatusD04.json', {
        headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
        signal: AbortSignal.timeout(4500),
      });
      if (res.ok) {
        const body = (await res.json()) as {
          data?: Array<{
            cctv?: {
              index?: string;
              inService?: string;
              location?: {
                locationName?: string;
                latitude?: string;
                longitude?: string;
                direction?: string;
              };
              imageData?: {
                streamingVideoURL?: string;
                static?: {currentImageURL?: string};
              };
            };
          }>;
        };
        const maxDist = Math.max(radiusKm, 8);
        for (const item of body.data ?? []) {
          const cam = item.cctv;
          if (!cam || cam.inService === 'false') continue;
          const camLat = Number.parseFloat(cam.location?.latitude || '');
          const camLng = Number.parseFloat(cam.location?.longitude || '');
          if (!Number.isFinite(camLat) || !Number.isFinite(camLng)) continue;
          const distKm = haversineKm(lat, lng, camLat, camLng);
          if (distKm > maxDist) continue;
          const liveUrl =
            cam.imageData?.streamingVideoURL || cam.imageData?.static?.currentImageURL;
          results.push({
            id: `caltrans-${cam.index || `${camLat.toFixed(4)}-${camLng.toFixed(4)}`}`,
            title: cam.location?.locationName
              ? `Caltrans CCTV · ${cam.location.locationName}`
              : 'Caltrans Highway Camera',
            cameraType: 'traffic',
            lat: camLat,
            lng: camLng,
            distanceKm: Math.round(distKm * 100) / 100,
            operator: 'Caltrans District 4 (Live Feed)',
            direction: cam.location?.direction || undefined,
            mapUrl: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${camLat},${camLng}`)}`,
            streetViewUrl: `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${encodeURIComponent(`${camLat},${camLng}`)}`,
            streamOrSourceUrl:
              liveUrl && /^https?:\/\//i.test(liveUrl)
                ? liveUrl
                : 'https://cwwp2.dot.ca.gov/vm/iframemap.htm',
            source: 'Caltrans Live CCTV API',
          });
        }
      }
    } catch {
      // non-fatal
    }
  }

  return results.sort((a, b) => a.distanceKm - b.distanceKm).slice(0, 16);
}

async function queryOverpassCameras(
  lat: number,
  lng: number,
  radiusKm: number
): Promise<{cameras: NearbyCameraSignal[]; ok: boolean}> {
  const clampedKm = Math.min(25, Math.max(0.5, radiusKm));
  const dLat = clampedKm / 111.32;
  const dLng = clampedKm / (111.32 * Math.max(0.2, Math.cos(toRadians(lat))));
  const bbox = `${(lat - dLat).toFixed(5)},${(lng - dLng).toFixed(5)},${(lat + dLat).toFixed(5)},${(lng + dLng).toFixed(5)}`;
  const query = `[out:json][timeout:5];(node["man_made"="surveillance"](${bbox});node["highway"="speed_camera"](${bbox});node["contact:webcam"](${bbox});node["url:webcam"](${bbox}););out body 50;`;

  const isSwitzerland = lat >= 45.7 && lat <= 47.9 && lng >= 5.9 && lng <= 10.6;
  const endpoints = isSwitzerland
    ? ['https://overpass.osm.ch/api/interpreter']
    : ['https://overpass-api.de/api/interpreter'];

  for (const endpoint of endpoints) {
    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
          Accept: 'application/json',
          'User-Agent': 'FindMe-OSINT-Workbench/1.0 (+https://localhost)',
        },
        body: `data=${encodeURIComponent(query)}`,
        signal: AbortSignal.timeout(OVERPASS_TIMEOUT_MS),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as {elements?: OverpassNode[]};
      if (!Array.isArray(json.elements)) continue;

      const cameras: NearbyCameraSignal[] = [];
      for (const el of json.elements) {
        if (typeof el.lat !== 'number' || typeof el.lon !== 'number') continue;
        cameras.push(
          buildCameraSignalFromTags(
            `osm-${el.id}`,
            lat,
            lng,
            el.lat,
            el.lon,
            el.tags ?? {},
            'OpenStreetMap Overpass Registry'
          )
        );
      }

      cameras.sort((a, b) => a.distanceKm - b.distanceKm);
      return {cameras: cameras.slice(0, 40), ok: true};
    } catch {
      // try next mirror
    }
  }

  return {cameras: [], ok: false};
}

async function discoverGroundedCityCameraPortals(
  anchorLabel: string,
  lat: number,
  lng: number,
  aiClient: GoogleGenAI | null
): Promise<NearbyCameraSignal[]> {
  if (!aiClient || !anchorLabel || anchorLabel.startsWith('Coordinates ')) return [];
  try {
    const cleanPlace = anchorLabel.replace(/\(.*?\)/g, '').trim();
    if (cleanPlace.length < 3) return [];

    const parts = cleanPlace.split(',').map((p) => p.trim()).filter(Boolean);
    const shortPlace =
      parts.length > 3 ? `${parts[0]}, ${parts[parts.length - 2]}, ${parts[parts.length - 1]}` : cleanPlace;

    const response = await aiClient.models.generateContent({
      model: 'gemini-3.5-flash-lite',
      contents: `Find official public municipal traffic camera portals or public live city webcam directories near "${shortPlace}" (coordinates ${lat.toFixed(3)}, ${lng.toFixed(3)}). List only real official DOT, highway, or public city webcam pages.`,
      config: {
        tools: [{googleSearch: {}}],
      },
    });

    const meta = response.candidates?.[0]?.groundingMetadata as
      | {
          groundingChunks?: Array<{web?: {title?: string; uri?: string}}>;
        }
      | undefined;

    const portals: NearbyCameraSignal[] = [];
    const seenUrls = new Set<string>();
    for (const chunk of meta?.groundingChunks ?? []) {
      const uri = chunk.web?.uri;
      const title = chunk.web?.title;
      if (!uri || !title || !/^https?:\/\//i.test(uri) || seenUrls.has(uri)) continue;
      if (
        !/(cam|traffic|dot|511|earthcam|skylinewebcams|webcam|transport|highways|tfl|caltrans|cctv|jamcam|live)/i.test(
          `${title} ${uri}`
        )
      ) {
        continue;
      }
      seenUrls.add(uri);
      portals.push({
        id: `portal-${portals.length + 1}`,
        title,
        cameraType: 'public_stream',
        lat,
        lng,
        distanceKm: 0,
        operator: cleanPlace,
        mapUrl: `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${lat},${lng}`)}`,
        streetViewUrl: `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${encodeURIComponent(`${lat},${lng}`)}`,
        streamOrSourceUrl: uri,
        source: 'Official Public Traffic / Webcam Portal',
      });
      if (portals.length >= 4) break;
    }
    return portals;
  } catch {
    return [];
  }
}

async function discoverNearbyAircraft(
  lat: number,
  lng: number
): Promise<NearbyAircraftSignal[]> {
  try {
    const latDelta = 0.85;
    const lngDelta = 0.85 / Math.max(0.25, Math.cos(toRadians(lat)));
    const lamin = Math.max(-90, lat - latDelta).toFixed(3);
    const lamax = Math.min(90, lat + latDelta).toFixed(3);
    const lomin = Math.max(-180, lng - lngDelta).toFixed(3);
    const lomax = Math.min(180, lng + lngDelta).toFixed(3);

    const res = await fetch(
      `https://opensky-network.org/api/states/all?lamin=${lamin}&lomin=${lomin}&lamax=${lamax}&lomax=${lomax}`,
      {
        headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
        signal: AbortSignal.timeout(OPENSKY_TIMEOUT_MS),
      }
    );
    if (!res.ok) return [];
    const data = (await res.json()) as {states?: Array<Array<unknown>>};
    if (!Array.isArray(data.states)) return [];

    const aircraft: NearbyAircraftSignal[] = [];
    for (const s of data.states) {
      const icao24 = typeof s[0] === 'string' ? s[0] : '';
      const callsign = typeof s[1] === 'string' ? s[1].trim() : '';
      const originCountry = typeof s[2] === 'string' ? s[2] : 'Unknown';
      const acLng = typeof s[5] === 'number' ? s[5] : undefined;
      const acLat = typeof s[6] === 'number' ? s[6] : undefined;
      const baroAlt = typeof s[7] === 'number' ? s[7] : undefined;
      const onGround = Boolean(s[8]);
      const velocity = typeof s[9] === 'number' ? s[9] : undefined;
      const heading = typeof s[10] === 'number' ? s[10] : undefined;

      if (acLat === undefined || acLng === undefined || onGround) continue;
      const distKm = haversineKm(lat, lng, acLat, acLng);
      aircraft.push({
        icao24,
        callsign: callsign || icao24.toUpperCase(),
        originCountry,
        lat: acLat,
        lng: acLng,
        altitudeMeters: baroAlt !== undefined ? Math.round(baroAlt) : undefined,
        velocityMs: velocity !== undefined ? Math.round(velocity) : undefined,
        headingDeg: heading !== undefined ? Math.round(heading) : undefined,
        distanceKm: Math.round(distKm * 10) / 10,
        source: 'OpenSky Network ADS-B',
      });
    }

    aircraft.sort((a, b) => a.distanceKm - b.distanceKm);
    return aircraft.slice(0, 12);
  } catch {
    return [];
  }
}

export function resolveTargetAnchorCoordinates(partial: {
  target: string;
  detectedType: InvestigationResult['detectedType'];
  faceIntel?: InvestigationResult['faceIntel'];
  profileLocations?: InvestigationResult['profileLocations'];
  macIntel?: InvestigationResult['macIntel'];
  geoIp?: InvestigationResult['geoIp'];
  emailIntel?: InvestigationResult['emailIntel'];
}): {lat: number; lng: number; label: string; source: string} | null {
  if (
    typeof partial.faceIntel?.exifLocation?.lat === 'number' &&
    typeof partial.faceIntel?.exifLocation?.lng === 'number'
  ) {
    return {
      lat: partial.faceIntel.exifLocation.lat,
      lng: partial.faceIntel.exifLocation.lng,
      label: partial.faceIntel.exifLocation.label,
      source: 'Photo EXIF Geotag',
    };
  }

  for (const loc of partial.profileLocations ?? []) {
    if (typeof loc.latitude === 'number' && typeof loc.longitude === 'number') {
      return {
        lat: loc.latitude,
        lng: loc.longitude,
        label: loc.resolvedAddress || loc.locationText,
        source: `Active Profile Location (${loc.source})`,
      };
    }
  }

  const bssid = partial.macIntel?.bssidLocations?.[0];
  if (bssid && typeof bssid.latitude === 'number' && typeof bssid.longitude === 'number') {
    return {
      lat: bssid.latitude,
      lng: bssid.longitude,
      label: bssid.address || [bssid.city, bssid.country].filter(Boolean).join(', ') || partial.target,
      source: `Wi-Fi BSSID (${bssid.source})`,
    };
  }

  if (
    partial.geoIp &&
    typeof partial.geoIp.latitude === 'number' &&
    typeof partial.geoIp.longitude === 'number'
  ) {
    const place = [partial.geoIp.city, partial.geoIp.region, partial.geoIp.country]
      .filter(Boolean)
      .join(', ');
    return {
      lat: partial.geoIp.latitude,
      lng: partial.geoIp.longitude,
      label: place || partial.geoIp.ip,
      source: `Resolved Network GeoIP (${partial.geoIp.ip})`,
    };
  }

  const mxGeo = partial.emailIntel?.mxIps?.find(
    (m) => typeof m.latitude === 'number' && typeof m.longitude === 'number'
  );
  if (mxGeo && typeof mxGeo.latitude === 'number' && typeof mxGeo.longitude === 'number') {
    const place = [mxGeo.city, mxGeo.region, mxGeo.country].filter(Boolean).join(', ');
    return {
      lat: mxGeo.latitude,
      lng: mxGeo.longitude,
      label: place || mxGeo.ip,
      source: `Mail Server GeoIP (${mxGeo.mxHost})`,
    };
  }

  return null;
}

export async function runGeoOverwatch(params: {
  lat: number;
  lng: number;
  label?: string;
  source?: string;
  radiusKm?: number;
  aiClient?: GoogleGenAI | null;
}): Promise<GeoOverwatchReport> {
  const lat = Number(params.lat);
  const lng = Number(params.lng);
  const radiusKm = Math.min(25, Math.max(0.5, Number(params.radiusKm ?? 5)));
  const anchorLabel =
    params.label?.trim() || `Coordinates ${lat.toFixed(4)}, ${lng.toFixed(4)}`;
  const anchorSource = params.source?.trim() || 'Target Coordinates';
  const warnings: string[] = [];

  const [satSettled, osmMapSettled, regionalSettled, overpassSettled, portalSettled, acSettled] =
    await Promise.allSettled([
      trackSatellitesOverTarget(lat, lng, warnings),
      queryOsmMapApiCameras(lat, lng, radiusKm),
      queryRegionalLiveCameras(lat, lng, radiusKm),
      queryOverpassCameras(lat, lng, radiusKm),
      discoverGroundedCityCameraPortals(anchorLabel, lat, lng, params.aiClient ?? null),
      discoverNearbyAircraft(lat, lng),
    ]);

  const satellites = satSettled.status === 'fulfilled' ? satSettled.value : [];
  const osmMapRes =
    osmMapSettled.status === 'fulfilled' ? osmMapSettled.value : {cameras: [], ok: false};
  const regionalCams = regionalSettled.status === 'fulfilled' ? regionalSettled.value : [];
  const overpassRes =
    overpassSettled.status === 'fulfilled' ? overpassSettled.value : {cameras: [], ok: false};
  const portals = portalSettled.status === 'fulfilled' ? portalSettled.value : [];

  if (!osmMapRes.ok && !overpassRes.ok && regionalCams.length === 0) {
    warnings.push(
      'Public camera registries returned intermittent timeouts; regional portals and Street View coordinates remain active.'
    );
  }

  const dedupedCameras: NearbyCameraSignal[] = [];
  const seenCamKeys = new Set<string>();
  for (const cam of [...regionalCams, ...overpassRes.cameras, ...osmMapRes.cameras]) {
    const coordKey = `${cam.lat.toFixed(5)},${cam.lng.toFixed(5)}`;
    if (seenCamKeys.has(cam.id) || seenCamKeys.has(coordKey)) continue;
    seenCamKeys.add(cam.id);
    seenCamKeys.add(coordKey);
    dedupedCameras.push(cam);
  }
  dedupedCameras.sort((a, b) => a.distanceKm - b.distanceKm);

  const cameras = [...dedupedCameras.slice(0, 40), ...portals].slice(0, 46);
  const aircraft = acSettled.status === 'fulfilled' ? acSettled.value : [];

  return {
    anchorLat: Math.round(lat * 100000) / 100000,
    anchorLng: Math.round(lng * 100000) / 100000,
    anchorLabel,
    anchorSource,
    radiusKm,
    checkedAt: new Date().toISOString(),
    cameras,
    satellites,
    aircraft,
    warnings,
  };
}

// -------------------------------------------------------------
// PUBLIC ENVIRONMENT TELEMETRY ENGINE (OPEN-SOURCE FEEDS)
// -------------------------------------------------------------

interface FeedCache<T> {
  data: T;
  timestamp: number;
}

let earthquakeCache: FeedCache<EarthquakeRecord[]> | null = null;
let hazardCache: FeedCache<HazardEventRecord[]> | null = null;
let noaaAlertsCache: FeedCache<SevereWeatherAlertRecord[]> | null = null;
const weatherCache = new Map<string, FeedCache<WeatherTelemetry>>();

const FEED_CACHE_TTL_MS = 3 * 60 * 1000; // 3 minutes

export async function fetchUsgsEarthquakes(): Promise<{records: EarthquakeRecord[]; latencyMs: number; error?: string}> {
  if (earthquakeCache && Date.now() - earthquakeCache.timestamp < FEED_CACHE_TTL_MS) {
    return {records: earthquakeCache.data, latencyMs: 0};
  }
  const start = Date.now();
  try {
    const res = await fetch('https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_day.geojson', {
      headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`USGS HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      features?: Array<{
        id: string;
        properties: {
          mag: number;
          place: string;
          time: number;
          alert: string | null;
          tsunami: number;
          url: string;
        };
        geometry: {
          coordinates: [number, number, number];
        };
      }>;
    };

    const records: EarthquakeRecord[] = [];
    if (Array.isArray(data.features)) {
      for (const feat of data.features.slice(0, 150)) {
        if (!feat.geometry?.coordinates || feat.geometry.coordinates.length < 2) continue;
        const [lng, lat, depthKm] = feat.geometry.coordinates;
        if (!Number.isFinite(lat) || !Number.isFinite(lng)) continue;
        records.push({
          id: feat.id || `eq-${lat}-${lng}-${feat.properties.time}`,
          place: feat.properties.place || 'Unknown Location',
          mag: Number(feat.properties.mag ?? 0),
          lat,
          lng,
          depthKm: Number(depthKm ?? 0),
          time: new Date(feat.properties.time).toISOString(),
          alert: feat.properties.alert || null,
          tsunami: Number(feat.properties.tsunami ?? 0),
          url: feat.properties.url || 'https://earthquake.usgs.gov/',
        });
      }
    }
    earthquakeCache = {data: records, timestamp: Date.now()};
    return {records, latencyMs: Date.now() - start};
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    if (earthquakeCache) {
      return {records: earthquakeCache.data, latencyMs: Date.now() - start, error: errMsg};
    }
    return {records: [], latencyMs: Date.now() - start, error: errMsg};
  }
}

export async function fetchNasaEonetHazards(): Promise<{records: HazardEventRecord[]; latencyMs: number; error?: string}> {
  if (hazardCache && Date.now() - hazardCache.timestamp < FEED_CACHE_TTL_MS) {
    return {records: hazardCache.data, latencyMs: 0};
  }
  const start = Date.now();
  try {
    const res = await fetch('https://eonet.gsfc.nasa.gov/api/v3/events?status=open&limit=60', {
      headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'},
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) {
      throw new Error(`NASA EONET HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      events?: Array<{
        id: string;
        title: string;
        categories?: Array<{title: string}>;
        geometry?: Array<{
          date: string;
          coordinates: [number, number] | number[];
        }>;
        sources?: Array<{url: string}>;
      }>;
    };

    const records: HazardEventRecord[] = [];
    if (Array.isArray(data.events)) {
      for (const ev of data.events) {
        if (!ev.geometry || ev.geometry.length === 0) continue;
        const latestGeo = ev.geometry[ev.geometry.length - 1];
        if (!latestGeo.coordinates || latestGeo.coordinates.length < 2) continue;
        const [lng, lat] = latestGeo.coordinates;
        if (!Number.isFinite(lat) || !Number.isFinite(lng)) continue;
        records.push({
          id: ev.id,
          title: ev.title || 'Environmental Hazard',
          category: ev.categories?.[0]?.title || 'Natural Hazard',
          lat,
          lng,
          date: latestGeo.date || new Date().toISOString(),
          source: 'NASA EONET',
          url: ev.sources?.[0]?.url || 'https://eonet.gsfc.nasa.gov/',
        });
      }
    }
    hazardCache = {data: records, timestamp: Date.now()};
    return {records, latencyMs: Date.now() - start};
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    if (hazardCache) {
      return {records: hazardCache.data, latencyMs: Date.now() - start, error: errMsg};
    }
    return {records: [], latencyMs: Date.now() - start, error: errMsg};
  }
}

export async function fetchNoaaWeatherAlerts(): Promise<{records: SevereWeatherAlertRecord[]; latencyMs: number; error?: string}> {
  if (noaaAlertsCache && Date.now() - noaaAlertsCache.timestamp < FEED_CACHE_TTL_MS) {
    return {records: noaaAlertsCache.data, latencyMs: 0};
  }
  const start = Date.now();
  try {
    const res = await fetch('https://api.weather.gov/alerts/active?status=actual&message_type=alert&limit=50', {
      headers: {
        'User-Agent': 'FindMe-OSINT-Workbench/1.0 (contact@findme-osint.local)',
        Accept: 'application/geo+json',
      },
      signal: AbortSignal.timeout(6000),
    });
    if (!res.ok) {
      throw new Error(`NOAA NWS HTTP ${res.status}`);
    }
    const data = (await res.json()) as {
      features?: Array<{
        id: string;
        properties: {
          event: string;
          headline: string;
          severity: SevereWeatherAlertRecord['severity'];
          urgency: string;
          areaDesc: string;
          effective: string;
          expires: string;
        };
        geometry?: {
          type: string;
          coordinates: any;
        } | null;
      }>;
    };

    const records: SevereWeatherAlertRecord[] = [];
    if (Array.isArray(data.features)) {
      for (const feat of data.features) {
        let lat = 0;
        let lng = 0;
        const geom = feat.geometry;
        if (geom && geom.coordinates) {
          if (geom.type === 'Point' && Array.isArray(geom.coordinates)) {
            lng = geom.coordinates[0];
            lat = geom.coordinates[1];
          } else if (geom.type === 'Polygon' && Array.isArray(geom.coordinates[0])) {
            const ring = geom.coordinates[0];
            const sum = ring.reduce((acc: [number, number], pt: number[]) => [acc[0] + pt[0], acc[1] + pt[1]], [0, 0]);
            lng = sum[0] / ring.length;
            lat = sum[1] / ring.length;
          }
        }
        if (!Number.isFinite(lat) || !Number.isFinite(lng) || (lat === 0 && lng === 0)) {
          continue;
        }

        records.push({
          id: feat.id,
          event: feat.properties.event || 'Severe Weather Alert',
          headline: feat.properties.headline || feat.properties.event,
          severity: feat.properties.severity || 'Unknown',
          urgency: feat.properties.urgency || 'Expected',
          areaDesc: feat.properties.areaDesc || 'Affected Region',
          lat,
          lng,
          effective: feat.properties.effective || new Date().toISOString(),
          expires: feat.properties.expires || new Date(Date.now() + 86400000).toISOString(),
        });
      }
    }
    noaaAlertsCache = {data: records, timestamp: Date.now()};
    return {records, latencyMs: Date.now() - start};
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    if (noaaAlertsCache) {
      return {records: noaaAlertsCache.data, latencyMs: Date.now() - start, error: errMsg};
    }
    return {records: [], latencyMs: Date.now() - start, error: errMsg};
  }
}

function getWeatherDescription(code: number): string {
  if (code === 0) return 'Clear Sky';
  if (code === 1 || code === 2) return 'Mainly Clear / Partly Cloudy';
  if (code === 3) return 'Overcast';
  if (code === 45 || code === 48) return 'Foggy';
  if (code >= 51 && code <= 55) return 'Drizzle';
  if (code >= 61 && code <= 65) return 'Rain Showers';
  if (code >= 71 && code <= 77) return 'Snow Flurries';
  if (code >= 80 && code <= 82) return 'Heavy Rain Showers';
  if (code >= 95 && code <= 99) return 'Thunderstorm';
  return 'Variable Conditions';
}

export async function fetchOpenMeteoWeather(
  lat: number,
  lng: number
): Promise<{telemetry: WeatherTelemetry | null; latencyMs: number; error?: string}> {
  const key = `${lat.toFixed(2)},${lng.toFixed(2)}`;
  const cached = weatherCache.get(key);
  if (cached && Date.now() - cached.timestamp < FEED_CACHE_TTL_MS) {
    return {telemetry: cached.data, latencyMs: 0};
  }
  const start = Date.now();
  try {
    const [weatherRes, aqiRes] = await Promise.all([
      fetch(
        `https://api.open-meteo.com/v1/forecast?latitude=${lat}&longitude=${lng}&current=temperature_2m,relative_humidity_2m,wind_speed_10m,weather_code`,
        {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(4500)}
      ),
      fetch(
        `https://air-quality-api.open-meteo.com/v1/air-quality?latitude=${lat}&longitude=${lng}&current=us_aqi,pm2_5,pm10`,
        {headers: {'User-Agent': 'FindMe-OSINT-Workbench/1.0'}, signal: AbortSignal.timeout(4500)}
      ),
    ]);

    let temp = 20;
    let humidity = 50;
    let wind = 10;
    let code = 0;
    if (weatherRes.ok) {
      const wData = (await weatherRes.json()) as any;
      if (wData.current) {
        temp = Math.round(Number(wData.current.temperature_2m ?? 20));
        humidity = Math.round(Number(wData.current.relative_humidity_2m ?? 50));
        wind = Math.round(Number(wData.current.wind_speed_10m ?? 10));
        code = Number(wData.current.weather_code ?? 0);
      }
    }

    let aqi = 35;
    let pm25 = 8;
    let pm10 = 15;
    if (aqiRes.ok) {
      const aData = (await aqiRes.json()) as any;
      if (aData.current) {
        aqi = Math.round(Number(aData.current.us_aqi ?? 35));
        pm25 = Math.round(Number(aData.current.pm2_5 ?? 8));
        pm10 = Math.round(Number(aData.current.pm10 ?? 15));
      }
    }

    const telemetry: WeatherTelemetry = {
      temperatureC: temp,
      humidityPercent: humidity,
      windSpeedKmh: wind,
      weatherCode: code,
      weatherDesc: getWeatherDescription(code),
      aqi,
      pm25,
      pm10,
      lat,
      lng,
      timestamp: new Date().toISOString(),
    };
    weatherCache.set(key, {data: telemetry, timestamp: Date.now()});
    return {telemetry, latencyMs: Date.now() - start};
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return {telemetry: null, latencyMs: Date.now() - start, error: errMsg};
  }
}

export async function getPublicEnvironmentBundle(params: {
  lat: number;
  lng: number;
  radiusKm?: number;
}): Promise<PublicEnvironmentBundle> {
  const lat = Number(params.lat);
  const lng = Number(params.lng);
  const radiusKm = Number(params.radiusKm ?? 10);

  const [eqSettled, hazardSettled, noaaSettled, weatherSettled, overwatchSettled] = await Promise.allSettled([
    fetchUsgsEarthquakes(),
    fetchNasaEonetHazards(),
    fetchNoaaWeatherAlerts(),
    fetchOpenMeteoWeather(lat, lng),
    runGeoOverwatch({lat, lng, radiusKm}),
  ]);

  const eqRes = eqSettled.status === 'fulfilled' ? eqSettled.value : {records: [], latencyMs: 0, error: 'Failed to settle'};
  const hazardRes = hazardSettled.status === 'fulfilled' ? hazardSettled.value : {records: [], latencyMs: 0, error: 'Failed to settle'};
  const noaaRes = noaaSettled.status === 'fulfilled' ? noaaSettled.value : {records: [], latencyMs: 0, error: 'Failed to settle'};
  const weatherRes = weatherSettled.status === 'fulfilled' ? weatherSettled.value : {telemetry: null, latencyMs: 0, error: 'Failed to settle'};
  const overwatch = overwatchSettled.status === 'fulfilled' ? overwatchSettled.value : null;

  const sourceStatuses: GeoEngineSourceStatus[] = [
    {
      source_id: 'usgs_earthquakes',
      name: 'USGS Real-time Earthquake GeoJSON',
      category: 'earthquakes',
      enabled: true,
      status: eqRes.error ? (eqRes.records.length > 0 ? 'degraded' : 'offline') : 'online',
      message: eqRes.error ? `Intermittent: ${eqRes.error}` : `${eqRes.records.length} global seismic events tracked`,
      last_check: new Date().toISOString(),
      record_count: eqRes.records.length,
      latency_ms: eqRes.latencyMs,
    },
    {
      source_id: 'nasa_eonet',
      name: 'NASA EONET Natural Hazard Feeds',
      category: 'hazards',
      enabled: true,
      status: hazardRes.error ? (hazardRes.records.length > 0 ? 'degraded' : 'offline') : 'online',
      message: hazardRes.error ? `Intermittent: ${hazardRes.error}` : `${hazardRes.records.length} open natural hazards active`,
      last_check: new Date().toISOString(),
      record_count: hazardRes.records.length,
      latency_ms: hazardRes.latencyMs,
    },
    {
      source_id: 'noaa_alerts',
      name: 'NOAA NWS Severe Weather Watches/Warnings',
      category: 'weather',
      enabled: true,
      status: noaaRes.error ? (noaaRes.records.length > 0 ? 'degraded' : 'offline') : 'online',
      message: noaaRes.error ? `Intermittent: ${noaaRes.error}` : `${noaaRes.records.length} active weather advisories registered`,
      last_check: new Date().toISOString(),
      record_count: noaaRes.records.length,
      latency_ms: noaaRes.latencyMs,
    },
    {
      source_id: 'open_meteo',
      name: 'Open-Meteo Atmospheric & AQI Telemetry',
      category: 'weather',
      enabled: true,
      status: weatherRes.telemetry ? 'online' : 'degraded',
      message: weatherRes.telemetry
        ? `${weatherRes.telemetry.weatherDesc} (${weatherRes.telemetry.temperatureC}°C, AQI ${weatherRes.telemetry.aqi})`
        : 'Telemetry unavailable',
      last_check: new Date().toISOString(),
      record_count: weatherRes.telemetry ? 1 : 0,
      latency_ms: weatherRes.latencyMs,
    },
    {
      source_id: 'celestrak_satellites',
      name: 'CelesTrak NORAD SGP4 Propagator',
      category: 'satellites',
      enabled: true,
      status: overwatch?.satellites.length ? 'online' : 'degraded',
      message: `${overwatch?.satellites.length ?? 0} tracked satellites overhead`,
      last_check: new Date().toISOString(),
      record_count: overwatch?.satellites.length ?? 0,
    },
    {
      source_id: 'opensky_adsb',
      name: 'OpenSky & ADS-B.lol Aircraft Network',
      category: 'aviation',
      enabled: true,
      status: overwatch?.aircraft.length ? 'online' : 'degraded',
      message: `${overwatch?.aircraft.length ?? 0} aircraft in radius`,
      last_check: new Date().toISOString(),
      record_count: overwatch?.aircraft.length ?? 0,
    },
    {
      source_id: 'public_cctv',
      name: 'OpenStreetMap & Municipal Camera Feeds',
      category: 'cameras',
      enabled: true,
      status: overwatch?.cameras.length ? 'online' : 'degraded',
      message: `${overwatch?.cameras.length ?? 0} cameras registered`,
      last_check: new Date().toISOString(),
      record_count: overwatch?.cameras.length ?? 0,
    },
  ];

  return {
    earthquakes: eqRes.records,
    hazards: hazardRes.records,
    weatherAlerts: noaaRes.records,
    weatherTelemetry: weatherRes.telemetry,
    aircraft: overwatch?.aircraft ?? [],
    satellites: overwatch?.satellites ?? [],
    cameras: overwatch?.cameras ?? [],
    sourceStatuses,
    timestamp: new Date().toISOString(),
  };
}
