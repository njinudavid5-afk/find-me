import React, {useEffect, useMemo, useState} from 'react';
import {
  AdvancedMarker,
  APILoadingStatus,
  APIProvider,
  InfoWindow,
  Map as GoogleMap,
  Pin,
  useAdvancedMarkerRef,
  useApiLoadingStatus,
  useMap,
} from '@vis.gl/react-google-maps';
import {ArrowUpRight, Crosshair, MapPin} from 'lucide-react';

export interface OsintMapMarker {
  id: string;
  title: string;
  subtitle: string;
  kind: 'ip' | 'exif' | 'clue';
  lat: number;
  lng: number;
}

interface OsintGoogleMapProps {
  markers: OsintMapMarker[];
  zoom?: number;
  heightClass?: string;
  isDark?: boolean;
  caption?: string;
}

const MARKER_COLORS: Record<OsintMapMarker['kind'], {bg: string; border: string; glyph: string}> = {
  ip: {bg: '#2563eb', border: '#1d4ed8', glyph: '#ffffff'},
  exif: {bg: '#059669', border: '#047857', glyph: '#ffffff'},
  clue: {bg: '#d97706', border: '#b45309', glyph: '#ffffff'},
};

const MapCameraSync: React.FC<{
  markers: OsintMapMarker[];
  zoom: number;
  focusedMarker: OsintMapMarker | null;
}> = ({markers, zoom, focusedMarker}) => {
  const map = useMap();

  useEffect(() => {
    if (!map || markers.length === 0) return;

    if (focusedMarker && markers.length > 1) {
      map.panTo({lat: focusedMarker.lat, lng: focusedMarker.lng});
      const currentZoom = map.getZoom() ?? zoom;
      if (currentZoom < Math.max(zoom, 13)) {
        map.setZoom(Math.max(zoom, 13));
      }
      return;
    }

    if (markers.length === 1) {
      map.setCenter({lat: markers[0].lat, lng: markers[0].lng});
      map.setZoom(zoom);
      return;
    }

    let north = -90;
    let south = 90;
    let east = -180;
    let west = 180;
    for (const m of markers) {
      if (m.lat > north) north = m.lat;
      if (m.lat < south) south = m.lat;
      if (m.lng > east) east = m.lng;
      if (m.lng < west) west = m.lng;
    }
    if (north === south && east === west) {
      map.setCenter({lat: north, lng: east});
      map.setZoom(zoom);
    } else {
      map.fitBounds({north, south, east, west}, 56);
    }
  }, [map, markers, zoom, focusedMarker]);

  return null;
};

const MapStatusNotice: React.FC = () => {
  const status = useApiLoadingStatus();
  if (status === APILoadingStatus.FAILED || status === APILoadingStatus.AUTH_FAILURE) {
    return (
      <div className="px-3 py-2 text-xs text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/30 border-t border-amber-200 dark:border-amber-900/50">
        Interactive Google Map could not initialize with the current key. Use the direct coordinate links below to open Google Maps or Street View.
      </div>
    );
  }
  return null;
};

const SingleOsintMarker: React.FC<{
  marker: OsintMapMarker;
  isOpen: boolean;
  onSelect: () => void;
  onClose: () => void;
}> = ({marker, isOpen, onSelect, onClose}) => {
  const [markerRef, markerInstance] = useAdvancedMarkerRef();
  const colors = MARKER_COLORS[marker.kind];

  return (
    <>
      <AdvancedMarker
        ref={markerRef}
        position={{lat: marker.lat, lng: marker.lng}}
        title={`${marker.title} (${marker.lat.toFixed(6)}, ${marker.lng.toFixed(6)})`}
        onClick={onSelect}
      >
        <Pin
          background={colors.bg}
          borderColor={colors.border}
          glyphColor={colors.glyph}
          scale={1.15}
        />
      </AdvancedMarker>
      {isOpen && markerInstance && (
        <InfoWindow
          anchor={markerInstance}
          maxWidth={280}
          onCloseClick={onClose}
        >
          <div className="p-1 text-slate-900 space-y-1">
            <div className="text-xs font-bold">{marker.title}</div>
            <div className="text-[11px] text-slate-600">{marker.subtitle}</div>
            <div className="text-[11px] font-mono font-semibold text-emerald-700">
              GPS: {marker.lat.toFixed(6)}, {marker.lng.toFixed(6)}
            </div>
            <a
              href={`https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${marker.lat},${marker.lng}`)}`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-[11px] font-semibold text-blue-600 hover:underline pt-0.5"
            >
              <span>Open in Google Maps</span>
              <ArrowUpRight className="w-3 h-3" />
            </a>
          </div>
        </InfoWindow>
      )}
    </>
  );
};

export const OsintGoogleMap: React.FC<OsintGoogleMapProps> = ({
  markers,
  zoom = 10,
  heightClass = 'h-[320px]',
  isDark = false,
  caption,
}) => {
  const apiKey = import.meta.env.VITE_GOOGLE_MAPS_API_KEY?.trim() ?? '';
  const validMarkers = useMemo(
    () =>
      markers.filter(
        (m) =>
          Number.isFinite(m.lat) &&
          Number.isFinite(m.lng) &&
          Math.abs(m.lat) <= 90 &&
          Math.abs(m.lng) <= 180
      ),
    [markers]
  );

  const [openMarkerId, setOpenMarkerId] = useState<string | null>(
    validMarkers[0]?.id ?? null
  );
  const [focusedMarker, setFocusedMarker] = useState<OsintMapMarker | null>(null);

  const markersSignature = validMarkers.map((m) => `${m.id}:${m.lat.toFixed(5)},${m.lng.toFixed(5)}`).join('|');
  useEffect(() => {
    setOpenMarkerId(validMarkers[0]?.id ?? null);
    setFocusedMarker(null);
  }, [markersSignature]); // eslint-disable-line react-hooks/exhaustive-deps

  if (validMarkers.length === 0) return null;

  const active = validMarkers.find((m) => m.id === openMarkerId) ?? validMarkers[0];
  const googleMapsUrl = `https://www.google.com/maps/search/?api=1&query=${encodeURIComponent(`${active.lat},${active.lng}`)}`;
  const streetViewUrl = `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=${encodeURIComponent(`${active.lat},${active.lng}`)}`;

  return (
    <div className="rounded-xl border border-slate-200 dark:border-slate-800 overflow-hidden bg-slate-50 dark:bg-slate-950/60">
      <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-white dark:bg-slate-900/70">
        <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-100">
          <MapPin className="w-3.5 h-3.5 text-blue-600 dark:text-blue-400 shrink-0" />
          <span>{caption ?? active.title}</span>
          <span className="font-mono text-[11px] font-medium px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-500/20">
            {active.lat.toFixed(6)}, {active.lng.toFixed(6)}
          </span>
        </div>
        <div className="flex items-center gap-3 text-xs">
          <a
            href={googleMapsUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-blue-600 dark:text-blue-400 hover:underline font-medium"
          >
            <span>Google Maps</span>
            <ArrowUpRight className="w-3 h-3" />
          </a>
          <a
            href={streetViewUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-300 hover:underline font-medium"
          >
            <span>Street View</span>
            <ArrowUpRight className="w-3 h-3" />
          </a>
        </div>
      </div>

      {apiKey ? (
        <APIProvider apiKey={apiKey} libraries={['marker']} language="en">
          <div className={`w-full ${heightClass}`}>
            <GoogleMap
              mapId="DEMO_MAP_ID"
              defaultCenter={{lat: active.lat, lng: active.lng}}
              defaultZoom={zoom}
              gestureHandling="cooperative"
              colorScheme={isDark ? 'DARK' : 'LIGHT'}
              internalUsageAttributionIds={['gmp_mcp_codeassist_v1_aistudio']}
              style={{width: '100%', height: '100%'}}
            >
              <MapCameraSync markers={validMarkers} zoom={zoom} focusedMarker={focusedMarker} />
              {validMarkers.map((m) => (
                <SingleOsintMarker
                  key={m.id}
                  marker={m}
                  isOpen={openMarkerId === m.id}
                  onSelect={() => {
                    setOpenMarkerId((prev) => (prev === m.id ? null : m.id));
                    setFocusedMarker(m);
                  }}
                  onClose={() => setOpenMarkerId(null)}
                />
              ))}
            </GoogleMap>
          </div>
          <MapStatusNotice />
        </APIProvider>
      ) : (
        <div className="p-4 text-xs text-slate-500 dark:text-slate-400">
          Coordinates ready ({active.lat.toFixed(6)}, {active.lng.toFixed(6)}). Add a Google Maps API key in Settings to embed the interactive map view, or use the Google Maps / Street View links above.
        </div>
      )}

      {validMarkers.length > 1 && (
        <div className="px-4 py-2.5 border-t border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/50 flex flex-wrap gap-2">
          {validMarkers.map((m) => {
            const isSelected = m.id === active.id;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => {
                  setOpenMarkerId(m.id);
                  setFocusedMarker(m);
                }}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono transition-colors ${
                  isSelected
                    ? 'border-emerald-500 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 font-semibold'
                    : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:border-blue-400'
                }`}
              >
                <Crosshair className="w-3 h-3 shrink-0" />
                <span className="font-sans truncate max-w-[140px]">{m.title}</span>
                <span>
                  {m.lat.toFixed(5)}, {m.lng.toFixed(5)}
                </span>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
};
