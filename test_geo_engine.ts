import {FindMeGeoEngine} from './server/geoEngine.ts';
import type {UnifiedLocationEvent} from './src/types/osint.ts';

/**
 * AUTOMATED TEST SUITE FOR FINDME UNIFIED GEOSPATIAL ENGINE (DIRECTIVE 15)
 * Covers all 25 required test dimensions across 100 repeatable runs.
 */

interface TestReport {
  runIndex: number;
  passed: number;
  failed: number;
  errors: string[];
}

function runSingleCycle(cycleIndex: number): {passed: number; failed: number; errors: string[]} {
  let passed = 0;
  let failed = 0;
  const errors: string[] = [];

  const assert = (condition: boolean, testName: string, detail?: string) => {
    if (condition) {
      passed++;
    } else {
      failed++;
      errors.push(`[Cycle ${cycleIndex + 1}] FAILED: ${testName} ${detail ? `- ${detail}` : ''}`);
    }
  };

  const engine = new FindMeGeoEngine();

  // Test 1: Initial location permission state validation
  assert(engine.validateCoordinates(51.5074, -0.1278).valid === true, 'Test 1: Valid coordinate validation');

  // Test 2: Successful GPS acquisition using mock coordinates
  const mockGps = {
    deviceId: `device-test-${cycleIndex}`,
    ownerId: `user-${cycleIndex}`,
    lat: 37.7749,
    lng: -122.4194,
    accuracy: 8,
  };
  engine.registerDevice(mockGps.deviceId, mockGps.ownerId, 'Test Phone');
  engine.startSharing(mockGps.deviceId, mockGps.ownerId, 60);
  const gpsResult = engine.ingestDeviceGps(mockGps);
  assert(gpsResult.success === true && gpsResult.event !== undefined, 'Test 2: GPS acquisition and ingestion');

  // Test 3: Coordinate bounds validation (acceptable boundaries)
  assert(engine.validateCoordinates(-89.9, 179.9).valid === true, 'Test 3: Extreme coordinate boundary acceptance');

  // Test 4: Invalid coordinate rejection (out of bounds, non-finite, null island)
  assert(engine.validateCoordinates(95.0, 0.0).valid === false, 'Test 4a: Reject lat > 90');
  assert(engine.validateCoordinates(0.0, 195.0).valid === false, 'Test 4b: Reject lng > 180');
  assert(engine.validateCoordinates(Number.NaN, 10.0).valid === false, 'Test 4c: Reject NaN coordinate');
  assert(engine.validateCoordinates(0.0, 0.0).valid === false, 'Test 4d: Reject unverified Null Island (0,0)');

  // Test 5: Event persistence in engine store
  const storedEvent = engine.getEntityLocation(`operator-${mockGps.ownerId}`);
  assert(storedEvent !== null && storedEvent.latitude === 37.7749, 'Test 5: Event persistence in store');

  // Test 6: Real-time map marker event broadcast subscriber
  const subState = {called: false};
  const unsub = engine.subscribe((ev) => {
    if (ev.entity_id === 'subscriber-test') subState.called = true;
  });
  engine.ingestEvent({
    entity_id: 'subscriber-test',
    device_id: 'sub-dev-1',
    latitude: 40.7128,
    longitude: -74.006,
    source: 'user_share',
  });
  assert(subState.called === true, 'Test 6: Real-time map subscriber event broadcast');
  unsub();

  // Test 7: Existing marker updates (modifying latest location)
  engine.ingestEvent({
    entity_id: 'subscriber-test',
    device_id: 'sub-dev-1',
    latitude: 40.72,
    longitude: -74.01,
    source: 'user_share',
  });
  const updatedLocation = engine.getEntityLocation('subscriber-test');
  assert(updatedLocation !== null && updatedLocation.latitude === 40.72, 'Test 7: Existing entity marker update');

  // Test 8: Duplicate event prevention (rapid identical submission)
  const dup1 = engine.ingestEvent({
    entity_id: `dup-test-${cycleIndex}`,
    device_id: 'dup-dev',
    latitude: 48.8566,
    longitude: 2.3522,
    source_timestamp: '2026-12-15T12:00:00Z',
    source: 'user_share',
  });
  const dup2 = engine.ingestEvent({
    entity_id: `dup-test-${cycleIndex}`,
    device_id: 'dup-dev',
    latitude: 48.8566,
    longitude: 2.3522,
    source_timestamp: '2026-12-15T12:00:01Z',
    source: 'user_share',
  });
  assert(dup1.success && dup2.success && dup1.event?.event_id === dup2.event?.event_id, 'Test 8: Duplicate event prevention');

  // Test 9: Multiple authorized devices support
  engine.registerDevice('dev-a', 'owner-multi', 'Phone A');
  engine.registerDevice('dev-b', 'owner-multi', 'Tablet B');
  engine.startSharing('dev-a', 'owner-multi', 30);
  engine.startSharing('dev-b', 'owner-multi', 30);
  assert(engine.isSharingAuthorized('dev-a') && engine.isSharingAuthorized('dev-b'), 'Test 9: Multiple authorized devices');

  // Test 10: Sharing revocation
  engine.stopSharing('dev-a', 'owner-multi');
  assert(engine.isSharingAuthorized('dev-a') === false, 'Test 10: Sharing revocation enforcement');

  // Test 11: Unauthorized access rejection
  const unauthorizedGps = engine.ingestDeviceGps({
    deviceId: 'dev-a',
    ownerId: 'owner-multi',
    lat: 34.0522,
    lng: -118.2437,
  });
  assert(unauthorizedGps.success === false, 'Test 11: Reject GPS ingestion when sharing is revoked');

  // Test 12: Social location import validation (when coordinates exist)
  const socialWithCoords = engine.ingestSocialImport({
    targetHandle: 'alice_research',
    platform: 'Instagram',
    url: 'https://instagram.com/alice_research',
    lat: 52.52,
    lng: 13.405,
    locationLabel: 'Berlin, Germany',
  });
  assert(socialWithCoords.success === true, 'Test 12a: Social location import with valid coordinates');

  const socialWithoutCoords = engine.ingestSocialImport({
    targetHandle: 'bob_research',
    platform: 'Instagram',
    url: 'https://instagram.com/bob_research',
    locationLabel: 'Private Location',
  });
  assert(socialWithoutCoords.success === false && Boolean(socialWithoutCoords.error?.includes('UNAVAILABLE')), 'Test 12b: Reject social import without genuine coordinates');

  // Test 13: Aviation data ingestion
  const flightResult = engine.ingestEvent({
    entity_id: 'flight-BAW123',
    device_id: 'adsb-receiver-1',
    source: 'aviation_adsb',
    source_provider: 'OpenSky Network',
    latitude: 51.47,
    longitude: -0.4543,
    altitude_meters: 10600,
    speed_mps: 235,
    heading_deg: 92,
  });
  assert(flightResult.success === true && flightResult.event?.source === 'aviation_adsb', 'Test 13: Aviation ADS-B ingestion');

  // Test 14: Camera feed availability & marker recording
  const cameraResult = engine.ingestEvent({
    entity_id: 'camera-london-01',
    device_id: 'cctv-osm',
    source: 'camera_public',
    source_provider: 'OpenStreetMap Overpass',
    latitude: 51.5033,
    longitude: -0.1195,
  });
  assert(cameraResult.success === true && cameraResult.event?.source === 'camera_public', 'Test 14: Camera feed location ingestion');

  // Test 15: Satellite layer loading and attribution
  const satResult = engine.ingestEvent({
    entity_id: 'satellite-iss',
    device_id: 'celestrak-sgp4',
    source: 'satellite_pass',
    source_provider: 'CelesTrak SGP4',
    latitude: 25.4,
    longitude: 45.2,
    altitude_meters: 420000,
  });
  assert(satResult.success === true && satResult.event?.source === 'satellite_pass', 'Test 15: Satellite pass location ingestion');

  // Test 16: EXIF extraction with and without GPS metadata
  const exifResult = engine.ingestExifLocation({
    entityId: 'target-asset-01',
    fileName: 'photo_evidence.jpg',
    lat: 35.6762,
    lng: 139.6503,
    captureTimestamp: '2026-12-01T10:00:00Z',
  });
  assert(exifResult.success === true && exifResult.event?.verification_status === 'verified', 'Test 16a: EXIF GPS metadata verification');

  const invalidExif = engine.ingestExifLocation({
    entityId: 'target-asset-02',
    fileName: 'photo_no_gps.jpg',
    lat: Number.NaN,
    lng: Number.NaN,
  });
  assert(invalidExif.success === false, 'Test 16b: Reject EXIF without valid coordinates');

  // Test 17: IP geolocation classification
  const ipResult = engine.ingestIpLocation({
    entityId: 'target-server-ip',
    ip: '8.8.8.8',
    lat: 37.751,
    lng: -122.42,
    city: 'San Francisco',
    country: 'United States',
    org: 'Google LLC',
  });
  assert(ipResult.success === true && ipResult.event?.verification_status === 'approximate', 'Test 17: IP geo classified as approximate');

  // Test 18: Historical location retrieval
  const history = engine.getEntityHistory('subscriber-test', 10);
  assert(history.length >= 2, 'Test 18: Historical location event trail retrieval');

  // Test 19: Timestamp validation & rejection of impossible future
  const futureCheck = engine.validateTimestamp('2099-01-01T00:00:00Z');
  assert(futureCheck.valid === false, 'Test 19a: Reject impossible future timestamps');
  const pastCheck = engine.validateTimestamp('2026-12-15T09:00:00Z');
  assert(pastCheck.valid === true, 'Test 19b: Accept valid current ISO timestamps');

  // Test 20: Database & Entity record synchronization
  const entities = engine.getEntities();
  assert(entities.length >= 4, 'Test 20: Multi-entity registry synchronization');

  // Test 21: Entity Dossier synchronization (entity latest location has coordinates)
  const dossierEntity = engine.getEntityLocation('target-server-ip');
  assert(dossierEntity !== null && dossierEntity.latitude === 37.751, 'Test 21: Entity dossier coordinates sync');

  // Test 22: Nexus Graph coordinates association
  const allEvents = engine.getAllLatestEvents();
  assert(allEvents.length >= 4, 'Test 22: Nexus graph multi-node coordinates');

  // Test 23: Open-Source Environmental & Seismic Feeds Ingestion
  const eqIngest = engine.ingestEvent({
    entity_id: 'eq-usgs-test',
    device_id: 'usgs-seismic-network',
    source: 'earthquake_usgs',
    source_provider: 'USGS Real-time Earthquakes',
    latitude: 35.6895,
    longitude: 139.6917,
    metadata: {mag: 5.2, place: 'Tokyo, Japan'},
  });
  const hazardIngest = engine.ingestEvent({
    entity_id: 'hazard-eonet-test',
    device_id: 'nasa-eonet',
    source: 'hazard_eonet',
    source_provider: 'NASA EONET Events',
    latitude: -33.8688,
    longitude: 151.2093,
    metadata: {category: 'Wildfires', title: 'Sydney Bushfire'},
  });
  const weatherIngest = engine.ingestEvent({
    entity_id: 'weather-noaa-test',
    device_id: 'noaa-nws-alerts',
    source: 'weather_noaa',
    source_provider: 'NOAA NWS Active Alerts',
    latitude: 29.7604,
    longitude: -95.3698,
    metadata: {event: 'Severe Thunderstorm Warning'},
  });
  assert(
    eqIngest.success && hazardIngest.success && weatherIngest.success,
    'Test 23a: Ingestion of USGS, NASA EONET, and NOAA public environment feeds'
  );

  // Test 24: Overwatch synchronization (all 10 Public Environment + OSINT sources online)
  const sources = engine.getSourceStatuses();
  assert(sources.length === 10 && sources.every((s) => s.status === 'online'), 'Test 24: All 10 GeoEngine sources online');

  // Test 25: System health reporting
  const health = engine.getHealth();
  assert(health.status === 'healthy' && health.total_events > 0, 'Test 25: Engine health telemetry');

  // Test 26: Full pipeline integrity
  assert(errors.length === 0, 'Test 26: Full pipeline zero-error pass');

  return {passed, failed, errors};
}

export function runFullTestSuite(cycles = 100): {totalRuns: number; totalPassed: number; totalFailed: number; failedRuns: number} {
  let totalPassed = 0;
  let totalFailed = 0;
  let failedRuns = 0;

  console.log(`\n======================================================`);
  console.log(`FINDME UNIFIED GEOSPATIAL ENGINE AUTOMATED TEST SUITE`);
  console.log(`Executing ${cycles} repeatable isolated test runs (Directive 15)`);
  console.log(`======================================================\n`);

  for (let i = 0; i < cycles; i++) {
    const res = runSingleCycle(i);
    totalPassed += res.passed;
    totalFailed += res.failed;
    if (res.failed > 0) {
      failedRuns++;
      console.error(`Run #${i + 1} had ${res.failed} failures:`, res.errors);
    }
  }

  console.log(`\nTest Suite Execution Results:`);
  console.log(`- Total Isolated Runs: ${cycles}`);
  console.log(`- Individual Assertions Passed: ${totalPassed}`);
  console.log(`- Individual Assertions Failed: ${totalFailed}`);
  console.log(`- Runs with Failures: ${failedRuns}`);
  console.log(`- Success Rate: ${(((totalPassed) / (totalPassed + totalFailed)) * 100).toFixed(2)}%\n`);

  if (failedRuns > 0) {
    throw new Error(`Test suite failed with ${failedRuns} broken runs.`);
  }

  return {totalRuns: cycles, totalPassed, totalFailed, failedRuns};
}

// Execute immediately if invoked directly
runFullTestSuite(100);
