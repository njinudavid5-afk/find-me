import React, {useMemo, useState} from 'react';
import {Sun} from 'lucide-react';
import {computeSolarPosition, evaluateShadowMatch} from '../utils/solarChrono';

interface SolarChronoPanelProps {
  initialLat?: number;
  initialLng?: number;
}

export const SolarChronoPanel: React.FC<SolarChronoPanelProps> = ({
  initialLat = -1.2921,
  initialLng = 36.8219,
}) => {
  const [lat, setLat] = useState(String(initialLat.toFixed(4)));
  const [lng, setLng] = useState(String(initialLng.toFixed(4)));
  const [utcInput, setUtcInput] = useState(() => new Date().toISOString().slice(0, 16));
  const [objHeight, setObjHeight] = useState('2.0');
  const [shadowLen, setShadowLen] = useState('');

  const latNum = Number.parseFloat(lat);
  const lngNum = Number.parseFloat(lng);
  const validCoords =
    Number.isFinite(latNum) && latNum >= -90 && latNum <= 90 && Number.isFinite(lngNum) && lngNum >= -180 && lngNum <= 180;

  const dateObj = useMemo(() => {
    const parsed = new Date(`${utcInput}:00Z`);
    return Number.isNaN(parsed.getTime()) ? new Date() : parsed;
  }, [utcInput]);

  const solar = useMemo(
    () => (validCoords ? computeSolarPosition(latNum, lngNum, dateObj) : null),
    [validCoords, latNum, lngNum, dateObj]
  );

  const shadowCheck = useMemo(() => {
    if (!solar || !solar.isDaylight) return null;
    const h = Number.parseFloat(objHeight);
    const l = Number.parseFloat(shadowLen);
    if (!Number.isFinite(h) || h <= 0 || !Number.isFinite(l) || l <= 0) return null;
    return evaluateShadowMatch(h, l, solar.elevationDeg);
  }, [solar, objHeight, shadowLen]);

  // SVG compass line math (0° = North = top)
  const rad = (deg: number) => ((deg - 90) * Math.PI) / 180;
  const cx = 64;
  const cy = 64;
  const r = 46;

  return (
    <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
        <div className="space-y-0.5">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <Sun className="w-4 h-4 text-amber-500" />
            <span>Sun &amp; Shadow Chronolocation Calculator</span>
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Verify photo or video capture time and coordinates using astronomical solar azimuth, elevation, and shadow-length geometry (offline NOAA math, zero API keys).
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
        <div className="lg:col-span-5 grid grid-cols-2 gap-2.5 text-xs">
          <div>
            <label className="block text-slate-600 dark:text-slate-400 mb-1">Latitude</label>
            <input
              type="text"
              value={lat}
              onChange={(e) => setLat(e.target.value)}
              className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-slate-600 dark:text-slate-400 mb-1">Longitude</label>
            <input
              type="text"
              value={lng}
              onChange={(e) => setLng(e.target.value)}
              className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div className="col-span-2">
            <label className="block text-slate-600 dark:text-slate-400 mb-1">Capture Time (UTC)</label>
            <input
              type="datetime-local"
              value={utcInput}
              onChange={(e) => setUtcInput(e.target.value)}
              className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-slate-600 dark:text-slate-400 mb-1">Object Height (m)</label>
            <input
              type="number"
              min="0.01"
              step="0.1"
              value={objHeight}
              onChange={(e) => setObjHeight(e.target.value)}
              className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label className="block text-slate-600 dark:text-slate-400 mb-1">Measured Shadow (m)</label>
            <input
              type="number"
              min="0.01"
              step="0.1"
              value={shadowLen}
              onChange={(e) => setShadowLen(e.target.value)}
              placeholder="Optional check"
              className="w-full px-3 py-2 font-mono rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>
        </div>

        <div className="lg:col-span-3 flex justify-center">
          <svg
            viewBox="0 0 128 128"
            className="w-32 h-32 text-slate-300 dark:text-slate-700"
            role="img"
            aria-label="Solar azimuth and shadow direction compass"
          >
            <circle cx={cx} cy={cy} r={r} fill="none" stroke="currentColor" strokeWidth="1.25" />
            <circle cx={cx} cy={cy} r={r * 0.5} fill="none" stroke="currentColor" strokeDasharray="2 3" strokeWidth="1" />
            <text x={cx} y={13} textAnchor="middle" className="fill-slate-500 text-[9px] font-mono">N</text>
            <text x={cx} y={123} textAnchor="middle" className="fill-slate-500 text-[9px] font-mono">S</text>
            <text x={118} y={cy + 3} textAnchor="middle" className="fill-slate-500 text-[9px] font-mono">E</text>
            <text x={10} y={cy + 3} textAnchor="middle" className="fill-slate-500 text-[9px] font-mono">W</text>
            {solar && solar.isDaylight && (
              <>
                <line
                  x1={cx}
                  y1={cy}
                  x2={cx + Math.cos(rad(solar.shadowDirectionDeg)) * (r - 6)}
                  y2={cy + Math.sin(rad(solar.shadowDirectionDeg)) * (r - 6)}
                  stroke="#3b82f6"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                />
                <line
                  x1={cx}
                  y1={cy}
                  x2={cx + Math.cos(rad(solar.azimuthDeg)) * (r - 6)}
                  y2={cy + Math.sin(rad(solar.azimuthDeg)) * (r - 6)}
                  stroke="#f59e0b"
                  strokeWidth="2.5"
                  strokeLinecap="round"
                />
                <circle
                  cx={cx + Math.cos(rad(solar.azimuthDeg)) * (r - 6)}
                  cy={cy + Math.sin(rad(solar.azimuthDeg)) * (r - 6)}
                  r="4.5"
                  fill="#f59e0b"
                />
              </>
            )}
            <circle cx={cx} cy={cy} r="3" fill="currentColor" />
          </svg>
        </div>

        <div className="lg:col-span-4 space-y-2 text-xs">
          {!solar ? (
            <div className="text-red-600 dark:text-red-400">
              Enter valid latitude (-90 to 90) and longitude (-180 to 180).
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-x-4 gap-y-2 font-mono tabular-nums">
              <div>
                <div className="text-[11px] font-sans text-slate-500">Sun Elevation</div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {solar.elevationDeg}° ({solar.isDaylight ? 'Day' : 'Night'})
                </div>
              </div>
              <div>
                <div className="text-[11px] font-sans text-slate-500">Sun Azimuth</div>
                <div className="font-semibold text-amber-600 dark:text-amber-400">
                  {solar.azimuthDeg}°
                </div>
              </div>
              <div>
                <div className="text-[11px] font-sans text-slate-500">Shadow Bearing</div>
                <div className="font-semibold text-blue-600 dark:text-blue-400">
                  {solar.shadowDirectionDeg}° ({solar.compassBearingLabel})
                </div>
              </div>
              <div>
                <div className="text-[11px] font-sans text-slate-500">Shadow Ratio (L:H)</div>
                <div className="font-semibold text-slate-900 dark:text-slate-100">
                  {solar.shadowRatio !== null ? `${solar.shadowRatio}×` : 'N/A'}
                </div>
              </div>
              <div>
                <div className="text-[11px] font-sans text-slate-500">Sunrise / Sunset</div>
                <div className="text-slate-700 dark:text-slate-300">
                  {solar.sunriseUtc && solar.sunsetUtc ? `${solar.sunriseUtc.slice(0, 5)} / ${solar.sunsetUtc.slice(0, 5)}` : 'Polar'}
                </div>
              </div>
              <div>
                <div className="text-[11px] font-sans text-slate-500">Solar Noon</div>
                <div className="text-slate-700 dark:text-slate-300">{solar.solarNoonUtc}</div>
              </div>
            </div>
          )}

          {shadowCheck && (
            <div
              className={`mt-2 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs ${
                shadowCheck.verdict === 'consistent'
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : shadowCheck.verdict === 'marginal'
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-red-700 dark:text-red-400'
              }`}
            >
              Measured elevation <span className="font-mono font-semibold">{shadowCheck.measuredElevationDeg}°</span> (Δ{' '}
              <span className="font-mono font-semibold">{shadowCheck.deltaDeg}°</span>) —{' '}
              <strong className="capitalize">{shadowCheck.verdict}</strong> with this coordinate &amp; UTC time.
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
