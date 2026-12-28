import type {VideoContainerMetadata} from '../src/types/osint';

const MAC_EPOCH_OFFSET_MS = Date.UTC(1904, 0, 1, 0, 0, 0, 0);

const CONTAINER_BOX_TYPES = new Set([
  'moov',
  'trak',
  'mdia',
  'minf',
  'stbl',
  'udta',
  'meta',
  'ilst',
]);

const KNOWN_TEXT_ATOMS: Record<string, string> = {
  '\u00a9too': 'Software / Encoder',
  '\u00a9swr': 'Software',
  '\u00a9day': 'Recording Date',
  '\u00a9nam': 'Title',
  '\u00a9ART': 'Artist / Author',
  '\u00a9cmt': 'Comment',
  '\u00a9des': 'Description',
  '\u00a9mak': 'Device Make',
  '\u00a9mod': 'Device Model',
  '\u00a9enc': 'Encoder',
  '\u00a9xyz': 'ISO-6709 GPS',
  '\u00a9loci': 'Location Info',
  'loci': 'Location Info',
};

function macSecondsToIso(seconds: number): string | undefined {
  if (!Number.isFinite(seconds) || seconds <= 0) return undefined;
  const ms = MAC_EPOCH_OFFSET_MS + seconds * 1000;
  const minMs = Date.UTC(1990, 0, 1);
  const maxMs = Date.UTC(2050, 0, 1);
  if (ms < minMs || ms > maxMs) return undefined;
  return new Date(ms).toISOString();
}

export function parseIso6709Gps(raw: string): {
  latitude: number;
  longitude: number;
  altitudeMeters?: number;
  rawIso6709: string;
} | null {
  const cleaned = raw.trim().replace(/\0+$/g, '');
  // Matches formats like +37.7749-122.4194+010.500/ or -01.2921+036.8219/
  const match = cleaned.match(
    /([+-]\d{1,2}(?:\.\d+)?)([+-]\d{1,3}(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?\s*\/?/
  );
  if (!match) return null;
  const lat = Number(match[1]);
  const lng = Number(match[2]);
  const alt = match[3] !== undefined ? Number(match[3]) : undefined;
  if (
    !Number.isFinite(lat) ||
    !Number.isFinite(lng) ||
    Math.abs(lat) > 90 ||
    Math.abs(lng) > 180 ||
    (lat === 0 && lng === 0)
  ) {
    return null;
  }
  return {
    latitude: lat,
    longitude: lng,
    altitudeMeters: alt !== undefined && Number.isFinite(alt) ? Math.round(alt * 10) / 10 : undefined,
    rawIso6709: match[0].trim(),
  };
}

function readAtomType(buffer: Buffer, offset: number): string {
  return buffer.toString('latin1', offset, offset + 4);
}

function cleanPrintableText(buffer: Buffer, start: number, end: number): string {
  if (end <= start) return '';
  const slice = buffer.subarray(start, Math.min(end, start + 512));
  const utf8 = slice.toString('utf8').replace(/\0/g, ' ').replace(/[^\x20-\x7E\u00A0-\u024F°+\-./:;,()]/g, ' ');
  return utf8.replace(/\s+/g, ' ').trim();
}

function parseQuickTimeKeys(buffer: Buffer, start: number, end: number): string[] {
  const keys: string[] = [];
  if (start + 8 > end) return keys;
  const entryCount = buffer.readUInt32BE(start + 4);
  let pos = start + 8;
  const safeCount = Math.min(entryCount, 200);
  for (let i = 0; i < safeCount && pos + 8 <= end; i++) {
    const keySize = buffer.readUInt32BE(pos);
    if (keySize < 8 || pos + keySize > end) break;
    const keyName = cleanPrintableText(buffer, pos + 8, pos + keySize);
    keys.push(keyName);
    pos += keySize;
  }
  return keys;
}

function parseIlstDataPayload(buffer: Buffer, itemStart: number, itemEnd: number): string | null {
  let pos = itemStart;
  while (pos + 8 <= itemEnd) {
    const size = buffer.readUInt32BE(pos);
    const type = readAtomType(buffer, pos + 4);
    if (size < 8 || pos + size > itemEnd) break;
    if (type === 'data' && pos + 16 <= itemEnd) {
      return cleanPrintableText(buffer, pos + 16, pos + size);
    }
    pos += size;
  }
  return cleanPrintableText(buffer, itemStart, itemEnd) || null;
}

export function parseVideoContainerMetadata(
  buffer: Buffer,
  fileName: string,
  mimeType: string
): VideoContainerMetadata {
  const result: VideoContainerMetadata = {
    fileName,
    mimeType,
    sizeBytes: buffer.length,
    containerFormat: 'unknown',
    compatibleBrands: [],
    atomsFound: [],
    metadataTags: [],
    notes: [],
  };

  if (buffer.length < 12) {
    result.notes.push('File too small to contain valid video container headers.');
    return result;
  }

  const seenAtoms = new Set<string>();
  const seenTags = new Set<string>();
  const pushAtom = (type: string) => {
    const safe = type.replace(/[^\x20-\x7E\u00A9]/g, '?');
    if (safe && !seenAtoms.has(safe) && seenAtoms.size < 40) {
      seenAtoms.add(safe);
      result.atomsFound.push(safe);
    }
  };
  const pushTag = (tag: string, value: string) => {
    const cleanVal = value.trim();
    if (!cleanVal || cleanVal.length > 260) return;
    const key = `${tag.toLowerCase()}:${cleanVal.toLowerCase()}`;
    if (seenTags.has(key) || result.metadataTags.length >= 40) return;
    seenTags.add(key);
    result.metadataTags.push({tag, value: cleanVal});
  };

  // Detect WebM / Matroska (EBML magic bytes: 1A 45 DF A3)
  if (
    buffer[0] === 0x1a &&
    buffer[1] === 0x45 &&
    buffer[2] === 0xdf &&
    buffer[3] === 0xa3
  ) {
    result.containerFormat = 'webm_mkv';
    const headerAscii = buffer
      .subarray(0, Math.min(buffer.length, 4096))
      .toString('latin1');
    if (headerAscii.includes('webm')) {
      result.majorBrand = 'webm';
      pushTag('Container Format', 'WebM (EBML)');
    } else if (headerAscii.includes('matroska')) {
      result.majorBrand = 'matroska';
      pushTag('Container Format', 'Matroska / MKV (EBML)');
    }
    // Check common encoder/writing app strings near header
    const printable = buffer
      .subarray(0, Math.min(buffer.length, 16384))
      .toString('latin1')
      .replace(/[^\x20-\x7E]/g, ' ');
    const encoderMatch = printable.match(
      /(Lavf[\d.]+|Chrome|Firefox|Google|FFmpeg|libvpx|VP[89]|AV1|Safari|HandBrake|OBS)/i
    );
    if (encoderMatch) {
      result.softwareEncoder = encoderMatch[1];
      pushTag('Software / Encoder', encoderMatch[1]);
    }
    result.notes.push(
      'WebM/Matroska containers rarely store embedded GPS atoms; use frame scrubbing & visual geolocation below.'
    );
    return result;
  }

  // Detect ISO BMFF (MP4 / MOV / M4V / 3GP)
  const firstType = readAtomType(buffer, 4);
  if (firstType === 'ftyp' || buffer.length >= 16) {
    const ftypLook = firstType === 'ftyp';
    if (ftypLook) {
      result.containerFormat = 'mp4_mov';
      const ftypSize = buffer.readUInt32BE(0);
      const safeEnd = Math.min(ftypSize, buffer.length);
      if (safeEnd >= 12) {
        result.majorBrand = buffer.toString('latin1', 8, 12).trim();
        pushTag('Major Brand', result.majorBrand);
      }
      if (safeEnd >= 16) {
        for (let p = 16; p + 4 <= safeEnd; p += 4) {
          const brand = buffer.toString('latin1', p, p + 4).trim();
          if (brand && !result.compatibleBrands.includes(brand)) {
            result.compatibleBrands.push(brand);
          }
        }
        if (result.compatibleBrands.length > 0) {
          pushTag('Compatible Brands', result.compatibleBrands.join(', '));
        }
      }
    }
  }

  let hasMoovAtom = false;
  let quickTimeKeys: string[] = [];

  const walkBoxes = (start: number, end: number, depth: number) => {
    if (depth > 6) return;
    let offset = start;
    while (offset + 8 <= end) {
      let size = buffer.readUInt32BE(offset);
      const type = readAtomType(buffer, offset + 4);
      let headerSize = 8;

      if (size === 1) {
        if (offset + 16 > end) break;
        const hi = buffer.readUInt32BE(offset + 8);
        const lo = buffer.readUInt32BE(offset + 12);
        size = hi * 2 ** 32 + lo;
        headerSize = 16;
      } else if (size === 0) {
        size = end - offset;
      }

      if (size < headerSize || offset + size > end) {
        break;
      }

      const payloadStart = offset + headerSize;
      const boxEnd = offset + size;
      pushAtom(type);

      if (type === 'moov') {
        hasMoovAtom = true;
        result.containerFormat = 'mp4_mov';
      }

      if (type === 'mvhd' && payloadStart + 20 <= boxEnd) {
        const version = buffer.readUInt8(payloadStart);
        if (version === 1 && payloadStart + 32 <= boxEnd) {
          const cHi = buffer.readUInt32BE(payloadStart + 4);
          const cLo = buffer.readUInt32BE(payloadStart + 8);
          const mHi = buffer.readUInt32BE(payloadStart + 12);
          const mLo = buffer.readUInt32BE(payloadStart + 16);
          const timescale = buffer.readUInt32BE(payloadStart + 20);
          const dHi = buffer.readUInt32BE(payloadStart + 24);
          const dLo = buffer.readUInt32BE(payloadStart + 28);
          const cIso = macSecondsToIso(cHi * 2 ** 32 + cLo);
          const mIso = macSecondsToIso(mHi * 2 ** 32 + mLo);
          if (cIso) {
            result.creationTimeUtc = cIso;
            pushTag('Creation Time (UTC)', cIso);
          }
          if (mIso) {
            result.modificationTimeUtc = mIso;
            pushTag('Modification Time (UTC)', mIso);
          }
          if (timescale > 0) {
            const dur = (dHi * 2 ** 32 + dLo) / timescale;
            if (Number.isFinite(dur) && dur >= 0 && dur < 86400 * 30) {
              result.durationSeconds = Math.round(dur * 100) / 100;
              pushTag('Duration', `${result.durationSeconds}s`);
            }
          }
        } else {
          const creationSec = buffer.readUInt32BE(payloadStart + 4);
          const modSec = buffer.readUInt32BE(payloadStart + 8);
          const timescale = buffer.readUInt32BE(payloadStart + 12);
          const duration = buffer.readUInt32BE(payloadStart + 16);
          const cIso = macSecondsToIso(creationSec);
          const mIso = macSecondsToIso(modSec);
          if (cIso) {
            result.creationTimeUtc = cIso;
            pushTag('Creation Time (UTC)', cIso);
          }
          if (mIso) {
            result.modificationTimeUtc = mIso;
            pushTag('Modification Time (UTC)', mIso);
          }
          if (timescale > 0) {
            const dur = duration / timescale;
            if (Number.isFinite(dur) && dur >= 0 && dur < 86400 * 30) {
              result.durationSeconds = Math.round(dur * 100) / 100;
              pushTag('Duration', `${result.durationSeconds}s`);
            }
          }
        }
      } else if (type === 'keys') {
        quickTimeKeys = parseQuickTimeKeys(buffer, payloadStart, boxEnd);
      } else if (type === 'ilst') {
        // Walk ilst entries (may be standard ©xxx atoms or 1-indexed QuickTime keys)
        let pos = payloadStart;
        while (pos + 8 <= boxEnd) {
          const entrySize = buffer.readUInt32BE(pos);
          if (entrySize < 8 || pos + entrySize > boxEnd) break;
          const entryIndex = buffer.readUInt32BE(pos + 4);
          const entryType = readAtomType(buffer, pos + 4);
          const value = parseIlstDataPayload(buffer, pos + 8, pos + entrySize);

          if (value) {
            if (entryIndex >= 1 && entryIndex <= quickTimeKeys.length && quickTimeKeys[entryIndex - 1]) {
              const keyName = quickTimeKeys[entryIndex - 1];
              const lowerKey = keyName.toLowerCase();
              pushTag(keyName, value);
              if (lowerKey.includes('location.iso6709') || lowerKey.includes('gps')) {
                const parsedGps = parseIso6709Gps(value);
                if (parsedGps && !result.gps) {
                  result.gps = {...parsedGps, sourceAtom: keyName};
                }
              } else if (lowerKey.endsWith('.make') || lowerKey === 'make') {
                result.deviceMake = value;
              } else if (lowerKey.endsWith('.model') || lowerKey === 'model') {
                result.deviceModel = value;
              } else if (lowerKey.includes('software') || lowerKey.includes('encoder')) {
                result.softwareEncoder = value;
              } else if (lowerKey.includes('creationdate') && !result.creationTimeUtc) {
                result.creationTimeUtc = value;
              }
            } else if (KNOWN_TEXT_ATOMS[entryType]) {
              const label = KNOWN_TEXT_ATOMS[entryType];
              pushTag(label, value);
              if (entryType === '\u00a9xyz' || entryType === '\u00a9loci' || entryType === 'loci') {
                const parsedGps = parseIso6709Gps(value);
                if (parsedGps && !result.gps) {
                  result.gps = {...parsedGps, sourceAtom: entryType};
                }
              } else if (entryType === '\u00a9too' || entryType === '\u00a9swr' || entryType === '\u00a9enc') {
                result.softwareEncoder = value;
              } else if (entryType === '\u00a9mak') {
                result.deviceMake = value;
              } else if (entryType === '\u00a9mod') {
                result.deviceModel = value;
              }
            }
          }
          pos += entrySize;
        }
      } else if (type === '\u00a9xyz') {
        // QuickTime ©xyz directly inside udta: 2-byte length + 2-byte lang + ISO-6709 string
        let strStart = payloadStart;
        if (payloadStart + 4 <= boxEnd) {
          const strLen = buffer.readUInt16BE(payloadStart);
          if (strLen > 4 && strLen <= boxEnd - payloadStart - 4) {
            strStart = payloadStart + 4;
          }
        }
        const rawGps = cleanPrintableText(buffer, strStart, boxEnd);
        const parsedGps = parseIso6709Gps(rawGps);
        if (parsedGps) {
          result.gps = {...parsedGps, sourceAtom: '©xyz (QuickTime udta)'};
          pushTag('ISO-6709 GPS', parsedGps.rawIso6709);
        }
      } else if (KNOWN_TEXT_ATOMS[type] && !CONTAINER_BOX_TYPES.has(type)) {
        let strStart = payloadStart;
        if (payloadStart + 4 <= boxEnd) {
          const strLen = buffer.readUInt16BE(payloadStart);
          if (strLen > 0 && strLen <= boxEnd - payloadStart - 4) {
            strStart = payloadStart + 4;
          }
        }
        const val = cleanPrintableText(buffer, strStart, boxEnd);
        if (val) {
          pushTag(KNOWN_TEXT_ATOMS[type], val);
          if ((type === '\u00a9too' || type === '\u00a9swr') && !result.softwareEncoder) {
            result.softwareEncoder = val;
          }
        }
      } else if (type === 'meta') {
        // ISO BMFF 'meta' is a FullBox with 4-byte version/flags; QuickTime 'meta' omits them.
        const maybeChildType = payloadStart + 8 <= boxEnd ? readAtomType(buffer, payloadStart + 4) : '';
        const metaStart =
          CONTAINER_BOX_TYPES.has(maybeChildType) || maybeChildType === 'hdlr'
            ? payloadStart
            : payloadStart + 4;
        if (metaStart < boxEnd) {
          walkBoxes(metaStart, boxEnd, depth + 1);
        }
      } else if (CONTAINER_BOX_TYPES.has(type)) {
        walkBoxes(payloadStart, boxEnd, depth + 1);
      }

      offset = boxEnd;
    }
  };

  walkBoxes(0, buffer.length, 0);

  // Fallback scan for QuickTime ©xyz / location.ISO6709 strings inside clipped buffers
  if (!result.gps && result.containerFormat === 'mp4_mov') {
    const marker = Buffer.from('\u00a9xyz', 'latin1');
    const idx = buffer.indexOf(marker);
    if (idx !== -1 && idx + 8 < buffer.length) {
      const snippet = buffer
        .subarray(idx + 4, Math.min(idx + 64, buffer.length))
        .toString('latin1')
        .replace(/[^\x20-\x7E]/g, ' ');
      const parsed = parseIso6709Gps(snippet);
      if (parsed) {
        result.gps = {...parsed, sourceAtom: '©xyz (scan)'};
        pushTag('ISO-6709 GPS', parsed.rawIso6709);
      }
    }
  }

  if (result.containerFormat === 'mp4_mov' && !hasMoovAtom) {
    result.notes.push(
      'The MP4/MOV moov metadata atom was not found inside this slice (it may sit at the end of a large clip). Visual geolocation still works on any extracted frame.'
    );
  }
  if (result.gps) {
    result.notes.push(
      `Embedded GPS coordinates detected in ${result.gps.sourceAtom}: ${result.gps.latitude.toFixed(6)}, ${result.gps.longitude.toFixed(6)}.`
    );
  } else if (result.containerFormat === 'mp4_mov') {
    result.notes.push(
      'No embedded GPS atom found (social platforms like TikTok/Instagram strip ©xyz tags on upload). Use Visual Geolocation + ROI micro-OCR on paused frames.'
    );
  }

  return result;
}
