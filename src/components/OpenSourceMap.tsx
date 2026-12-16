import React, {useMemo} from 'react';
import type {GeoSourceKind} from '../types/osint';
import {UnifiedGeospatialMap, type UnifiedMapMarker} from './UnifiedGeospatialMap';

export interface OpenSourceMapMarker {
  id: string;
  title: string;
  subtitle: string;
  kind: 'ip' | 'exif' | 'clue' | 'camera' | 'satellite' | 'aircraft';
  lat: number;
  lng: number;
  timestamp?: string;
  provider?: string;
  metadata?: Record<string, unknown>;
}

export interface OpenSourceMapProps {
  markers: OpenSourceMapMarker[];
  zoom?: number;
  heightClass?: string;
  isDark?: boolean;
  caption?: string;
}

const KIND_TO_SOURCE: Record<OpenSourceMapMarker['kind'], GeoSourceKind> = {
  ip: 'ip_approximate',
  exif: 'exif_metadata',
  clue: 'social_import',
  camera: 'camera_public',
  satellite: 'satellite_pass',
  aircraft: 'aviation_adsb',
};

const KIND_TO_PROVIDER: Record<OpenSourceMapMarker['kind'], string> = {
  ip: 'IPWhois / IPinfo Public GeoIP (Open-Source Attribution)',
  exif: 'Image EXIF GPS Metadata',
  clue: 'Public Social Profile Disclosure',
  camera: 'OpenStreetMap Overpass Public Camera Index',
  satellite: 'CelesTrak SGP4 Orbital Propagator',
  aircraft: 'OpenSky Network ADS-B',
};

export const OpenSourceMap: React.FC<OpenSourceMapProps> = ({
  markers,
  zoom = 10,
  heightClass = 'h-[320px]',
  isDark = false,
  caption,
}) => {
  const unifiedMarkers = useMemo<UnifiedMapMarker[]>(() => {
    const fallbackTimestamp = new Date().toISOString();
    return markers
      .filter((m) => Number.isFinite(m.lat) && Number.isFinite(m.lng))
      .map((m) => ({
        id: m.id,
        title: m.title,
        subtitle: m.subtitle,
        source: KIND_TO_SOURCE[m.kind] || 'user_share',
        provider: m.provider || KIND_TO_PROVIDER[m.kind] || 'FindMe OpenGeo Engine',
        lat: m.lat,
        lng: m.lng,
        timestamp: m.timestamp || fallbackTimestamp,
        verificationStatus: m.kind === 'exif' ? 'verified' : 'approximate',
        freshnessStatus: 'current',
        consentStatus: 'public_sensor',
        metadata: m.metadata,
      }));
  }, [markers]);

  if (unifiedMarkers.length === 0) return null;

  return (
    <UnifiedGeospatialMap
      markers={unifiedMarkers}
      zoom={zoom}
      heightClass={heightClass}
      isDark={isDark}
      caption={caption}
      showLiveGpsController={false}
    />
  );
};
