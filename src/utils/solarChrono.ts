// Pure client-side astronomical solar position & shadow chronolocation math (NOAA approximation)
// Zero API keys, zero network calls.

export interface SolarPositionResult {
  elevationDeg: number;
  azimuthDeg: number;
  shadowDirectionDeg: number;
  shadowRatio: number | null; // shadow length per 1 unit object height (null when sun below horizon)
  isDaylight: boolean;
  solarNoonUtc: string;
  sunriseUtc: string | null;
  sunsetUtc: string | null;
  compassBearingLabel: string;
}

const DEG2RAD = Math.PI / 180;
const RAD2DEG = 180 / Math.PI;

function toJulianDay(date: Date): number {
  return date.getTime() / 86_400_000 + 2_440_587.5;
}

function normalizeDeg(deg: number): number {
  return ((deg % 360) + 360) % 360;
}

function bearingToCompass(deg: number): string {
  const dirs = ['N', 'NNE', 'NE', 'ENE', 'E', 'ESE', 'SE', 'SSE', 'S', 'SSW', 'SW', 'WSW', 'W', 'WNW', 'NW', 'NNW'];
  return dirs[Math.round(normalizeDeg(deg) / 22.5) % 16];
}

function minutesToUtcString(baseDate: Date, utcMinutes: number): string {
  const dayStart = Date.UTC(baseDate.getUTCFullYear(), baseDate.getUTCMonth(), baseDate.getUTCDate());
  const d = new Date(dayStart + utcMinutes * 60_000);
  return d.toISOString().slice(11, 16) + ' UTC';
}

export function computeSolarPosition(
  latDeg: number,
  lngDeg: number,
  date: Date
): SolarPositionResult {
  const jd = toJulianDay(date);
  const jc = (jd - 2_451_545.0) / 36_525.0;

  const geomMeanLongSun = normalizeDeg(280.46646 + jc * (36_000.76983 + jc * 0.0003032));
  const geomMeanAnomSun = 357.52911 + jc * (35_999.05029 - 0.0001537 * jc);
  const eccentEarthOrbit = 0.016708634 - jc * (0.000042037 + 0.0000001267 * jc);

  const sunEqOfCtr =
    Math.sin(geomMeanAnomSun * DEG2RAD) * (1.914602 - jc * (0.004817 + 0.000014 * jc)) +
    Math.sin(2 * geomMeanAnomSun * DEG2RAD) * (0.019993 - 0.000101 * jc) +
    Math.sin(3 * geomMeanAnomSun * DEG2RAD) * 0.000289;

  const sunTrueLong = geomMeanLongSun + sunEqOfCtr;
  const sunAppLong = sunTrueLong - 0.00569 - 0.00478 * Math.sin((125.04 - 1934.136 * jc) * DEG2RAD);

  const meanObliqEcliptic =
    23 + (26 + (21.448 - jc * (46.815 + jc * (0.00059 - jc * 0.001813))) / 60) / 60;
  const obliqCorr = meanObliqEcliptic + 0.00256 * Math.cos((125.04 - 1934.136 * jc) * DEG2RAD);

  const sunDeclinDeg =
    Math.asin(Math.sin(obliqCorr * DEG2RAD) * Math.sin(sunAppLong * DEG2RAD)) * RAD2DEG;

  const varY = Math.pow(Math.tan((obliqCorr / 2) * DEG2RAD), 2);
  const eqOfTimeMin =
    4 *
    RAD2DEG *
    (varY * Math.sin(2 * geomMeanLongSun * DEG2RAD) -
      2 * eccentEarthOrbit * Math.sin(geomMeanAnomSun * DEG2RAD) +
      4 * eccentEarthOrbit * varY * Math.sin(geomMeanAnomSun * DEG2RAD) * Math.cos(2 * geomMeanLongSun * DEG2RAD) -
      0.5 * varY * varY * Math.sin(4 * geomMeanLongSun * DEG2RAD) -
      1.25 * eccentEarthOrbit * eccentEarthOrbit * Math.sin(2 * geomMeanAnomSun * DEG2RAD));

  const utcMinutes =
    date.getUTCHours() * 60 + date.getUTCMinutes() + date.getUTCSeconds() / 60;
  const trueSolarTimeMin = ((utcMinutes + eqOfTimeMin + 4 * lngDeg) % 1440 + 1440) % 1440;
  const hourAngleDeg = trueSolarTimeMin / 4 < 0 ? trueSolarTimeMin / 4 + 180 : trueSolarTimeMin / 4 - 180;

  const cosZenith =
    Math.sin(latDeg * DEG2RAD) * Math.sin(sunDeclinDeg * DEG2RAD) +
    Math.cos(latDeg * DEG2RAD) * Math.cos(sunDeclinDeg * DEG2RAD) * Math.cos(hourAngleDeg * DEG2RAD);
  const clampedCosZenith = Math.min(1, Math.max(-1, cosZenith));
  const zenithDeg = Math.acos(clampedCosZenith) * RAD2DEG;
  const elevationDeg = 90 - zenithDeg;

  const sinZenith = Math.sin(zenithDeg * DEG2RAD);
  const cosLat = Math.cos(latDeg * DEG2RAD);
  let azimuthDeg = 0;
  if (Math.abs(cosLat * sinZenith) > 1e-6) {
    const cosAz = Math.min(
      1,
      Math.max(
        -1,
        (Math.sin(latDeg * DEG2RAD) * Math.cos(zenithDeg * DEG2RAD) -
          Math.sin(sunDeclinDeg * DEG2RAD)) /
          (cosLat * sinZenith)
      )
    );
    const rawAz = Math.acos(cosAz) * RAD2DEG;
    azimuthDeg = hourAngleDeg > 0 ? normalizeDeg(rawAz + 180) : normalizeDeg(540 - rawAz);
  }

  const shadowDirectionDeg = normalizeDeg(azimuthDeg + 180);
  const isDaylight = elevationDeg > 0;
  const shadowRatio =
    isDaylight && elevationDeg > 0.5 ? 1 / Math.tan(elevationDeg * DEG2RAD) : null;

  const solarNoonMin = 720 - 4 * lngDeg - eqOfTimeMin;
  const haCos =
    Math.cos(90.833 * DEG2RAD) / (Math.cos(latDeg * DEG2RAD) * Math.cos(sunDeclinDeg * DEG2RAD)) -
    Math.tan(latDeg * DEG2RAD) * Math.tan(sunDeclinDeg * DEG2RAD);

  let sunriseUtc: string | null = null;
  let sunsetUtc: string | null = null;
  if (haCos >= -1 && haCos <= 1) {
    const haSunriseDeg = Math.acos(haCos) * RAD2DEG;
    sunriseUtc = minutesToUtcString(date, solarNoonMin - 4 * haSunriseDeg);
    sunsetUtc = minutesToUtcString(date, solarNoonMin + 4 * haSunriseDeg);
  }

  return {
    elevationDeg: Math.round(elevationDeg * 100) / 100,
    azimuthDeg: Math.round(azimuthDeg * 10) / 10,
    shadowDirectionDeg: Math.round(shadowDirectionDeg * 10) / 10,
    shadowRatio: shadowRatio !== null ? Math.round(shadowRatio * 100) / 100 : null,
    isDaylight,
    solarNoonUtc: minutesToUtcString(date, solarNoonMin),
    sunriseUtc,
    sunsetUtc,
    compassBearingLabel: bearingToCompass(shadowDirectionDeg),
  };
}

export function evaluateShadowMatch(
  objectHeight: number,
  shadowLength: number,
  expectedElevationDeg: number
): {measuredElevationDeg: number; deltaDeg: number; verdict: 'consistent' | 'marginal' | 'inconsistent'} {
  const measuredElevationDeg = Math.atan2(objectHeight, Math.max(shadowLength, 1e-4)) * RAD2DEG;
  const deltaDeg = Math.abs(measuredElevationDeg - expectedElevationDeg);
  const verdict = deltaDeg <= 3 ? 'consistent' : deltaDeg <= 8 ? 'marginal' : 'inconsistent';
  return {
    measuredElevationDeg: Math.round(measuredElevationDeg * 100) / 100,
    deltaDeg: Math.round(deltaDeg * 100) / 100,
    verdict,
  };
}
