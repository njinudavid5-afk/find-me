import React, {useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {
  AlertCircle,
  ArrowUpRight,
  Bookmark,
  Check,
  Crop,
  Download,
  Film,
  Image as ImageIcon,
  Layers,
  Loader2,
  MapPin,
  Pause,
  Play,
  RotateCcw,
  Satellite,
  ScanSearch,
  SkipBack,
  SkipForward,
  Sparkles,
  Upload,
} from 'lucide-react';
import type {
  MapFocusRequest,
  PinnedObservable,
  TargetType,
  VideoContainerMetadata,
  VisualGeoAnalysisResult,
  VisualGeoCandidate,
} from '../types/osint';
import {decryptTransportAes256, type SealedAesPayload} from '../utils/cryptoVault';
import {UnifiedGeospatialMap, type UnifiedMapMarker} from './UnifiedGeospatialMap';

interface VisualGeoWorkbenchProps {
  authSession?: {
    token: string;
    transportKeyBase64: string;
  } | null;
  isDark?: boolean;
  onPivotTarget?: (target: string, type?: TargetType) => void;
  onPinObservable?: (obs: Omit<PinnedObservable, 'id' | 'addedAt'>) => void;
  pinnedValues?: Set<string>;
  onSendToOpenMap?: (markers: UnifiedMapMarker[], focus?: MapFocusRequest) => void;
}

interface NormalizedRect {
  x: number;
  y: number;
  w: number;
  h: number;
}

interface KeyframeThumb {
  timeSec: number;
  dataUrl: string;
}

const SPEED_OPTIONS = [0.1, 0.25, 0.5, 1] as const;
const MAX_VIDEO_META_SLICE_BYTES = 10 * 1024 * 1024;
const LARGE_VIDEO_SLICE_BYTES = 4 * 1024 * 1024;

function formatTimecode(sec: number): string {
  if (!Number.isFinite(sec) || sec < 0) return '00:00.00';
  const mins = Math.floor(sec / 60);
  const rem = sec - mins * 60;
  return `${String(mins).padStart(2, '0')}:${rem.toFixed(2).padStart(5, '0')}`;
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function drawCanvasToJpegBase64(canvas: HTMLCanvasElement, maxDim = 1440, quality = 0.88): string {
  const {width, height} = canvas;
  if (width === 0 || height === 0) return '';
  if (width <= maxDim && height <= maxDim) {
    return canvas.toDataURL('image/jpeg', quality);
  }
  const scale = maxDim / Math.max(width, height);
  const tmp = document.createElement('canvas');
  tmp.width = Math.max(1, Math.round(width * scale));
  tmp.height = Math.max(1, Math.round(height * scale));
  const ctx = tmp.getContext('2d');
  if (!ctx) return canvas.toDataURL('image/jpeg', quality);
  ctx.drawImage(canvas, 0, 0, tmp.width, tmp.height);
  return tmp.toDataURL('image/jpeg', quality);
}

export const VisualGeoWorkbench: React.FC<VisualGeoWorkbenchProps> = ({
  authSession,
  isDark = false,
  onPivotTarget,
  onPinObservable,
  pinnedValues,
  onSendToOpenMap,
}) => {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const stageCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const cropPreviewCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const loadedImageRef = useRef<HTMLImageElement | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const objectUrlRef = useRef<string | null>(null);
  const dragStartRef = useRef<{x: number; y: number} | null>(null);

  const [mediaKind, setMediaKind] = useState<'none' | 'video' | 'image'>('none');
  const [fileName, setFileName] = useState('');
  const [fileMime, setFileMime] = useState('');
  const [fileSize, setFileSize] = useState(0);
  const [mediaUrl, setMediaUrl] = useState<string | null>(null);
  const [isDraggingOver, setIsDraggingOver] = useState(false);

  // Video playback state
  const [duration, setDuration] = useState(0);
  const [currentTime, setCurrentTime] = useState(0);
  const [isPlaying, setIsPlaying] = useState(false);
  const [playbackRate, setPlaybackRate] = useState<number>(1);
  const [keyframes, setKeyframes] = useState<KeyframeThumb[]>([]);
  const [extractingKeyframes, setExtractingKeyframes] = useState(false);

  // ROI crop & enhancement state (normalized 0..1 coordinates on stage canvas)
  const [roi, setRoi] = useState<NormalizedRect | null>(null);
  const [contrastBoost, setContrastBoost] = useState(true);
  const [zoomScale, setZoomScale] = useState<number>(3);
  const [hasCropContent, setHasCropContent] = useState(false);

  // Container metadata & visual geolocation results
  const [videoMeta, setVideoMeta] = useState<VideoContainerMetadata | null>(null);
  const [videoMetaLoading, setVideoMetaLoading] = useState(false);
  const [videoMetaError, setVideoMetaError] = useState<string | null>(null);

  const [userNotes, setUserNotes] = useState('');
  const [analyzingMode, setAnalyzingMode] = useState<'full' | 'micro_ocr' | null>(null);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [analysisResult, setAnalysisResult] = useState<VisualGeoAnalysisResult | null>(null);

  // Embedded Satellite Map focus request
  const [localFocusRequest, setLocalFocusRequest] = useState<MapFocusRequest | null>(null);

  const cleanupMediaUrl = useCallback(() => {
    if (objectUrlRef.current) {
      URL.revokeObjectURL(objectUrlRef.current);
      objectUrlRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      cleanupMediaUrl();
    };
  }, [cleanupMediaUrl]);

  // Draw current video frame or loaded image onto the interactive stage canvas
  const renderStageFrame = useCallback(() => {
    const canvas = stageCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let srcWidth = 0;
    let srcHeight = 0;
    let drawable: CanvasImageSource | null = null;

    if (mediaKind === 'video' && videoRef.current && videoRef.current.readyState >= 2) {
      srcWidth = videoRef.current.videoWidth;
      srcHeight = videoRef.current.videoHeight;
      drawable = videoRef.current;
    } else if (mediaKind === 'image' && loadedImageRef.current && loadedImageRef.current.complete) {
      srcWidth = loadedImageRef.current.naturalWidth;
      srcHeight = loadedImageRef.current.naturalHeight;
      drawable = loadedImageRef.current;
    }

    if (!drawable || srcWidth === 0 || srcHeight === 0) return;
    if (canvas.width !== srcWidth || canvas.height !== srcHeight) {
      canvas.width = srcWidth;
      canvas.height = srcHeight;
    }
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(drawable, 0, 0, srcWidth, srcHeight);
  }, [mediaKind]);

  // Update the upscaled ROI crop preview canvas whenever ROI, contrast, or frame updates
  const renderCropPreview = useCallback(() => {
    const stage = stageCanvasRef.current;
    const preview = cropPreviewCanvasRef.current;
    if (!stage || !preview || !roi || roi.w < 0.01 || roi.h < 0.01) {
      setHasCropContent(false);
      return;
    }
    const sx = Math.max(0, Math.round(roi.x * stage.width));
    const sy = Math.max(0, Math.round(roi.y * stage.height));
    const sw = Math.max(4, Math.min(stage.width - sx, Math.round(roi.w * stage.width)));
    const sh = Math.max(4, Math.min(stage.height - sy, Math.round(roi.h * stage.height)));

    const targetW = Math.min(960, Math.max(200, Math.round(sw * zoomScale)));
    const targetH = Math.min(720, Math.max(120, Math.round((targetW * sh) / sw)));
    preview.width = targetW;
    preview.height = targetH;

    const ctx = preview.getContext('2d');
    if (!ctx) return;
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.filter = contrastBoost
      ? 'contrast(155%) saturate(112%) brightness(106%)'
      : 'none';
    ctx.clearRect(0, 0, targetW, targetH);
    ctx.drawImage(stage, sx, sy, sw, sh, 0, 0, targetW, targetH);
    ctx.filter = 'none';
    setHasCropContent(true);
  }, [roi, contrastBoost, zoomScale]);

  useEffect(() => {
    renderCropPreview();
  }, [renderCropPreview, currentTime, mediaKind]);

  // Keep stage canvas refreshed while video plays
  useEffect(() => {
    if (mediaKind !== 'video' || !isPlaying) return;
    let rafId = 0;
    const tick = () => {
      renderStageFrame();
      if (videoRef.current) {
        setCurrentTime(videoRef.current.currentTime);
      }
      rafId = requestAnimationFrame(tick);
    };
    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [mediaKind, isPlaying, renderStageFrame]);

  useEffect(() => {
    if (videoRef.current) {
      videoRef.current.playbackRate = playbackRate;
    }
  }, [playbackRate]);

  // Fetch container metadata for uploaded video files via AES-sealed backend endpoint
  const inspectVideoContainer = useCallback(
    async (file: File) => {
      if (!authSession) return;
      setVideoMetaLoading(true);
      setVideoMetaError(null);
      try {
        const readSize =
          file.size <= MAX_VIDEO_META_SLICE_BYTES ? file.size : LARGE_VIDEO_SLICE_BYTES;
        const sliceBuffer = await file.slice(0, readSize).arrayBuffer();
        const b64 = arrayBufferToBase64(sliceBuffer);
        const res = await fetch('/api/osint/video-metadata', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${authSession.token}`,
          },
          body: JSON.stringify({
            fileName: file.name,
            mimeType: file.type || 'video/mp4',
            dataBase64: b64,
            totalSizeBytes: file.size,
          }),
        });
        const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
        if (!res.ok || !raw.sealed) {
          throw new Error(raw.error || 'Could not parse video container metadata.');
        }
        const meta = await decryptTransportAes256<VideoContainerMetadata>(
          raw.sealed,
          authSession.transportKeyBase64
        );
        setVideoMeta(meta);
        if (meta.gps) {
          setLocalFocusRequest({
            lat: meta.gps.latitude,
            lng: meta.gps.longitude,
            zoom: 17,
            tileMode: 'satellite',
            markerId: 'video-meta-gps',
            nonce: Date.now(),
          });
        }
      } catch (err) {
        setVideoMetaError(
          err instanceof Error ? err.message : 'Container metadata inspection failed.'
        );
      } finally {
        setVideoMetaLoading(false);
      }
    },
    [authSession]
  );

  const handleLoadFile = useCallback(
    (file: File) => {
      const lowerName = file.name.toLowerCase();
      const isVideo =
        file.type.startsWith('video/') ||
        /\.(mp4|mov|webm|m4v|mkv)$/i.test(lowerName);
      const isImage =
        file.type.startsWith('image/') ||
        /\.(jpe?g|png|webp|gif)$/i.test(lowerName);

      if (!isVideo && !isImage) {
        setAnalysisError('Upload a video (.mp4, .mov, .webm) or image (.jpg, .png, .webp).');
        return;
      }

      cleanupMediaUrl();
      const url = URL.createObjectURL(file);
      objectUrlRef.current = url;

      setFileName(file.name);
      setFileMime(file.type || (isVideo ? 'video/mp4' : 'image/jpeg'));
      setFileSize(file.size);
      setMediaUrl(url);
      setIsPlaying(false);
      setCurrentTime(0);
      setDuration(0);
      setKeyframes([]);
      setRoi(null);
      setHasCropContent(false);
      setVideoMeta(null);
      setVideoMetaError(null);
      setAnalysisResult(null);
      setAnalysisError(null);

      if (isVideo) {
        setMediaKind('video');
        loadedImageRef.current = null;
        void inspectVideoContainer(file);
      } else {
        setMediaKind('image');
        const img = new Image();
        img.onload = () => {
          loadedImageRef.current = img;
          window.requestAnimationFrame(() => {
            renderStageFrame();
          });
        };
        img.onerror = () => {
          setAnalysisError('Could not decode that image file.');
        };
        img.src = url;
      }
    },
    [cleanupMediaUrl, inspectVideoContainer, renderStageFrame]
  );

  const handleTogglePlay = async () => {
    const vid = videoRef.current;
    if (!vid) return;
    if (vid.paused) {
      try {
        vid.playbackRate = playbackRate;
        await vid.play();
        setIsPlaying(true);
      } catch {
        setIsPlaying(false);
      }
    } else {
      vid.pause();
      setIsPlaying(false);
      renderStageFrame();
      renderCropPreview();
    }
  };

  const handleSeekTo = (timeSec: number) => {
    const vid = videoRef.current;
    if (!vid || !Number.isFinite(duration) || duration <= 0) return;
    const clamped = Math.max(0, Math.min(duration, timeSec));
    vid.pause();
    setIsPlaying(false);
    vid.currentTime = clamped;
    setCurrentTime(clamped);
  };

  const handleStepFrame = (deltaFrames: number) => {
    const frameStep = 1 / 30;
    handleSeekTo(currentTime + deltaFrames * frameStep);
  };

  const handleExtractKeyframes = async () => {
    const vid = videoRef.current;
    if (!vid || !mediaUrl || !Number.isFinite(duration) || duration <= 0) return;
    setExtractingKeyframes(true);
    setKeyframes([]);

    try {
      const sampleCount = 8;
      const offscreenVid = document.createElement('video');
      offscreenVid.muted = true;
      offscreenVid.playsInline = true;
      offscreenVid.preload = 'auto';
      offscreenVid.src = mediaUrl;

      await new Promise<void>((resolve, reject) => {
        offscreenVid.onloadeddata = () => resolve();
        offscreenVid.onerror = () => reject(new Error('Could not decode video for keyframes.'));
      });

      const thumbW = 192;
      const thumbH = Math.max(108, Math.round((thumbW * offscreenVid.videoHeight) / Math.max(1, offscreenVid.videoWidth)));
      const thumbCanvas = document.createElement('canvas');
      thumbCanvas.width = thumbW;
      thumbCanvas.height = thumbH;
      const ctx = thumbCanvas.getContext('2d');
      if (!ctx) return;

      const results: KeyframeThumb[] = [];
      for (let i = 0; i < sampleCount; i++) {
        const t = Math.min(duration - 0.05, Math.max(0, ((i + 0.5) / sampleCount) * duration));
        await new Promise<void>((resolve) => {
          const onSeeked = () => {
            offscreenVid.removeEventListener('seeked', onSeeked);
            resolve();
          };
          offscreenVid.addEventListener('seeked', onSeeked);
          offscreenVid.currentTime = t;
        });
        ctx.drawImage(offscreenVid, 0, 0, thumbW, thumbH);
        results.push({timeSec: t, dataUrl: thumbCanvas.toDataURL('image/jpeg', 0.72)});
      }
      setKeyframes(results);
      offscreenVid.src = '';
    } catch (err) {
      setAnalysisError(
        err instanceof Error ? err.message : 'Keyframe extraction failed for this codec.'
      );
    } finally {
      setExtractingKeyframes(false);
    }
  };

  // Interactive ROI box drawing on the stage canvas
  const getNormalizedPoint = (e: React.PointerEvent<HTMLCanvasElement>): {x: number; y: number} => {
    const rect = e.currentTarget.getBoundingClientRect();
    const x = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(1, rect.width)));
    const y = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(1, rect.height)));
    return {x, y};
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (mediaKind === 'none') return;
    if (mediaKind === 'video' && isPlaying && videoRef.current) {
      videoRef.current.pause();
      setIsPlaying(false);
      renderStageFrame();
    }
    e.currentTarget.setPointerCapture(e.pointerId);
    const pt = getNormalizedPoint(e);
    dragStartRef.current = pt;
    setRoi({x: pt.x, y: pt.y, w: 0, h: 0});
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    if (!dragStartRef.current) return;
    const pt = getNormalizedPoint(e);
    const start = dragStartRef.current;
    setRoi({
      x: Math.min(start.x, pt.x),
      y: Math.min(start.y, pt.y),
      w: Math.abs(pt.x - start.x),
      h: Math.abs(pt.y - start.y),
    });
  };

  const handlePointerUp = () => {
    dragStartRef.current = null;
    setRoi((prev) => {
      if (!prev || prev.w < 0.02 || prev.h < 0.02) return null;
      return prev;
    });
  };

  const handleDownloadSnapshot = (source: 'frame' | 'crop') => {
    const canvas = source === 'crop' ? cropPreviewCanvasRef.current : stageCanvasRef.current;
    if (!canvas || canvas.width === 0) return;
    const link = document.createElement('a');
    link.href = canvas.toDataURL('image/png');
    const base = fileName.replace(/\.[^.]+$/, '') || 'findme-frame';
    link.download =
      source === 'crop'
        ? `${base}-roi-${currentTime.toFixed(2)}s.png`
        : `${base}-frame-${currentTime.toFixed(2)}s.png`;
    link.click();
  };

  const handleRunVisualGeolocation = async (mode: 'full' | 'micro_ocr') => {
    if (!authSession) {
      setAnalysisError('Active FindMe session required to run visual geolocation.');
      return;
    }
    const stage = stageCanvasRef.current;
    if (!stage || stage.width === 0) {
      setAnalysisError('Load a video or photo first so a frame can be analyzed.');
      return;
    }

    if (mode === 'micro_ocr' && !hasCropContent) {
      setAnalysisError('Draw a crop rectangle over a sign, number, or micro-detail first.');
      return;
    }

    renderStageFrame();
    if (hasCropContent) renderCropPreview();

    setAnalyzingMode(mode);
    setAnalysisError(null);

    try {
      const frameDataUrl = drawCanvasToJpegBase64(stage, 1440, 0.86);
      const cropDataUrl =
        hasCropContent && cropPreviewCanvasRef.current
          ? cropPreviewCanvasRef.current.toDataURL('image/png')
          : '';

      const res = await fetch('/api/osint/visual-geolocate', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${authSession.token}`,
        },
        body: JSON.stringify({
          mode,
          imageBase64: frameDataUrl,
          mimeType: 'image/jpeg',
          ...(cropDataUrl ? {cropBase64: cropDataUrl, cropMimeType: 'image/png'} : {}),
          ...(userNotes.trim() ? {userNotes: userNotes.trim()} : {}),
        }),
      });
      const raw = (await res.json()) as {sealed?: SealedAesPayload; error?: string};
      if (!res.ok || !raw.sealed) {
        throw new Error(raw.error || 'Visual geolocation analysis failed.');
      }
      const decrypted = await decryptTransportAes256<VisualGeoAnalysisResult>(
        raw.sealed,
        authSession.transportKeyBase64
      );
      setAnalysisResult(decrypted);

      const firstGeocoded = decrypted.candidates.find(
        (c) => typeof c.lat === 'number' && typeof c.lng === 'number'
      );
      if (firstGeocoded && typeof firstGeocoded.lat === 'number' && typeof firstGeocoded.lng === 'number') {
        setLocalFocusRequest({
          lat: firstGeocoded.lat,
          lng: firstGeocoded.lng,
          zoom: 17,
          tileMode: 'satellite',
          markerId: firstGeocoded.id,
          nonce: Date.now(),
        });
      }
    } catch (err) {
      setAnalysisError(
        err instanceof Error ? err.message : 'Unable to analyze visual geolocation clues.'
      );
    } finally {
      setAnalyzingMode(null);
    }
  };

  // Build UnifiedMapMarker list for both the embedded Satellite verifier and full OpenMap handoff
  const satelliteMarkers = useMemo<UnifiedMapMarker[]>(() => {
    const list: UnifiedMapMarker[] = [];
    const nowIso = analysisResult?.analyzedAt || new Date().toISOString();

    if (videoMeta?.gps) {
      list.push({
        id: 'video-meta-gps',
        title: `Video Container GPS · ${fileName}`,
        subtitle: `Embedded ${videoMeta.gps.sourceAtom} (${videoMeta.gps.rawIso6709})`,
        source: 'exif_metadata',
        provider: `MP4/MOV ${videoMeta.gps.sourceAtom}`,
        lat: videoMeta.gps.latitude,
        lng: videoMeta.gps.longitude,
        altitudeMeters: videoMeta.gps.altitudeMeters ?? null,
        timestamp: videoMeta.creationTimeUtc || nowIso,
        verificationStatus: 'verified',
        freshnessStatus: 'historical',
        consentStatus: 'public_sensor',
      });
    }

    for (const cand of analysisResult?.candidates ?? []) {
      if (typeof cand.lat === 'number' && typeof cand.lng === 'number') {
        list.push({
          id: cand.id,
          title: cand.name,
          subtitle: `${[cand.cityOrRegion, cand.country].filter(Boolean).join(', ') || cand.resolvedAddress || 'Matched Venue'} · ${cand.confidence.toUpperCase()} match`,
          source: 'visual_geo',
          provider: 'FindMe Visual Geolocation (Gemini Vision + Grounded Web Search + Nominatim)',
          lat: cand.lat,
          lng: cand.lng,
          timestamp: nowIso,
          verificationStatus: cand.confidence === 'high' ? 'verified' : 'approximate',
          freshnessStatus: 'current',
          consentStatus: 'public_sensor',
          metadata: cand.referenceUrl ? {url: cand.referenceUrl} : undefined,
        });
      }
    }

    return list;
  }, [analysisResult, videoMeta, fileName]);

  const handleFocusCandidate = (cand: VisualGeoCandidate) => {
    if (typeof cand.lat !== 'number' || typeof cand.lng !== 'number') return;
    setLocalFocusRequest({
      lat: cand.lat,
      lng: cand.lng,
      zoom: 18,
      tileMode: 'satellite',
      markerId: cand.id,
      nonce: Date.now(),
    });
  };

  const handleOpenInMainMap = (cand?: VisualGeoCandidate) => {
    if (!onSendToOpenMap || satelliteMarkers.length === 0) return;
    const target =
      cand && typeof cand.lat === 'number' && typeof cand.lng === 'number'
        ? {lat: cand.lat, lng: cand.lng, id: cand.id}
        : satelliteMarkers[0]
          ? {lat: satelliteMarkers[0].lat, lng: satelliteMarkers[0].lng, id: satelliteMarkers[0].id}
          : null;
    onSendToOpenMap(
      satelliteMarkers,
      target
        ? {
            lat: target.lat,
            lng: target.lng,
            zoom: 18,
            tileMode: 'satellite',
            markerId: target.id,
            nonce: Date.now(),
          }
        : undefined
    );
  };

  return (
    <div className="space-y-6">
      {/* Top Workbench Header & File Picker */}
      <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Film className="w-5 h-5 text-teal-600 dark:text-teal-400" />
              <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
                Video Frame Scrubber &amp; Visual Geolocation Workbench
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 max-w-3xl">
              Scrub clips frame-by-frame in slow motion, crop micro-details (seat numbers, signage, watermarks) with contrast boost, parse MP4/MOV container metadata, run grounded visual search, and verify candidate venues directly on free high-resolution Satellite imagery.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept="video/mp4,video/quicktime,video/webm,video/*,image/*"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleLoadFile(file);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-teal-600 text-white hover:bg-teal-700 transition-colors whitespace-nowrap shrink-0"
            >
              <Upload className="w-3.5 h-3.5" />
              <span>{mediaKind === 'none' ? 'Load Video or Photo' : 'Replace Media'}</span>
            </button>

            {onSendToOpenMap && satelliteMarkers.length > 0 && (
              <button
                type="button"
                onClick={() => handleOpenInMainMap()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg border border-blue-500/40 bg-blue-500/10 text-blue-700 dark:text-blue-300 hover:bg-blue-500/20 transition-colors whitespace-nowrap shrink-0"
              >
                <Satellite className="w-3.5 h-3.5" />
                <span>Open All Pins in Full OpenMap</span>
              </button>
            )}
          </div>
        </div>

        {/* Media Empty Dropzone */}
        {mediaKind === 'none' ? (
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDraggingOver(true);
            }}
            onDragLeave={() => setIsDraggingOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDraggingOver(false);
              const file = e.dataTransfer.files?.[0];
              if (file) handleLoadFile(file);
            }}
            className={`w-full rounded-xl border border-dashed p-10 flex flex-col items-center justify-center gap-2 text-center transition-colors cursor-pointer ${
              isDraggingOver
                ? 'border-teal-500 bg-teal-50/70 dark:bg-teal-950/20'
                : 'border-slate-300 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-950/40 hover:border-teal-500/70'
            }`}
          >
            <div className="flex items-center gap-3 text-slate-400">
              <Film className="w-7 h-7" />
              <ImageIcon className="w-7 h-7" />
            </div>
            <div className="text-sm font-semibold text-slate-800 dark:text-slate-100">
              Drop a video clip (.mp4, .mov, .webm) or photo (.jpg, .png, .webp)
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">
              Frames stay local in your browser canvas until you trigger analysis. No map API keys required.
            </div>
          </button>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400">
            <div className="font-mono truncate tabular-nums">
              <span className="font-semibold text-slate-900 dark:text-slate-100">{fileName}</span>
              {' · '}
              {fileMime}
              {' · '}
              {(fileSize / (1024 * 1024)).toFixed(2)} MB
            </div>
            <div className="text-[11px]">
              Tip: Drag a rectangle across the preview frame to magnify &amp; OCR tiny details.
            </div>
          </div>
        )}
      </section>

      {/* Main Split Workbench (Frame/ROI Canvas + Controls/Metadata/Results) */}
      {mediaKind !== 'none' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left Column: Interactive Video/Frame Scrubber + ROI Canvas + Keyframes */}
          <div className="xl:col-span-7 space-y-4">
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 overflow-hidden">
              {/* Hidden native video decoder driving frame-accurate canvas rendering */}
              {mediaKind === 'video' && mediaUrl && (
                <video
                  ref={videoRef}
                  src={mediaUrl}
                  playsInline
                  muted
                  preload="auto"
                  className="hidden"
                  onLoadedMetadata={() => {
                    const vid = videoRef.current;
                    if (!vid) return;
                    setDuration(Number.isFinite(vid.duration) ? vid.duration : 0);
                    vid.playbackRate = playbackRate;
                  }}
                  onLoadedData={() => {
                    renderStageFrame();
                    renderCropPreview();
                  }}
                  onSeeked={() => {
                    renderStageFrame();
                    renderCropPreview();
                  }}
                  onEnded={() => {
                    setIsPlaying(false);
                    renderStageFrame();
                  }}
                />
              )}

              {/* Interactive Stage Canvas with Pixel-Aligned ROI Drag Overlay */}
              <div className="bg-slate-950 flex items-center justify-center select-none overflow-hidden min-h-[260px]">
                <div className="relative inline-block max-w-full leading-none">
                  <canvas
                    ref={stageCanvasRef}
                    onPointerDown={handlePointerDown}
                    onPointerMove={handlePointerMove}
                    onPointerUp={handlePointerUp}
                    onPointerCancel={handlePointerUp}
                    className="max-h-[460px] w-auto max-w-full block cursor-crosshair touch-none"
                  />

                  {roi && roi.w > 0.005 && roi.h > 0.005 && (
                    <div
                      className="pointer-events-none absolute border-2 border-teal-400 bg-teal-400/15 shadow-xs"
                      style={{
                        left: `${roi.x * 100}%`,
                        top: `${roi.y * 100}%`,
                        width: `${roi.w * 100}%`,
                        height: `${roi.h * 100}%`,
                      }}
                    />
                  )}
                </div>
              </div>

              {/* Clean ROI status strip under canvas (using percentage-accurate overlay inside canvas container below) */}
              {roi && (
                <div className="px-4 py-2 border-t border-slate-200 dark:border-slate-800 bg-teal-50/70 dark:bg-teal-950/20 flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-mono text-teal-800 dark:text-teal-300 tabular-nums">
                    ROI Crop: {Math.round(roi.w * 100)}% &times; {Math.round(roi.h * 100)}% at (
                    {Math.round(roi.x * 100)}%, {Math.round(roi.y * 100)}%)
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleDownloadSnapshot('crop')}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-teal-500/30 bg-white dark:bg-slate-900 text-teal-700 dark:text-teal-300 font-medium whitespace-nowrap"
                    >
                      <Download className="w-3 h-3" />
                      <span>Save Crop</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setRoi(null);
                        setHasCropContent(false);
                      }}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                    >
                      <RotateCcw className="w-3 h-3" />
                      <span>Clear ROI</span>
                    </button>
                  </div>
                </div>
              )}

              {/* Video Scrubber Controls */}
              {mediaKind === 'video' && (
                <div className="p-4 border-t border-slate-200 dark:border-slate-800 space-y-3 text-xs">
                  <div className="flex items-center gap-3">
                    <input
                      type="range"
                      min={0}
                      max={duration > 0 ? duration : 1}
                      step={0.01}
                      value={Math.min(currentTime, duration > 0 ? duration : 1)}
                      onChange={(e) => handleSeekTo(Number(e.target.value))}
                      aria-label="Video timeline scrubber"
                      className="flex-1 accent-teal-600 cursor-pointer"
                    />
                    <span className="font-mono text-[11px] text-slate-600 dark:text-slate-300 tabular-nums shrink-0">
                      {formatTimecode(currentTime)} / {formatTimecode(duration)}
                    </span>
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleStepFrame(-1)}
                        title="Previous frame (-1/30s)"
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                      >
                        <SkipBack className="w-3.5 h-3.5" />
                        <span>-1f</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => void handleTogglePlay()}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 font-semibold hover:opacity-90 whitespace-nowrap"
                      >
                        {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                        <span>{isPlaying ? 'Pause' : 'Play'}</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => handleStepFrame(1)}
                        title="Next frame (+1/30s)"
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                      >
                        <span>+1f</span>
                        <SkipForward className="w-3.5 h-3.5" />
                      </button>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-500 mr-0.5">Speed</span>
                      {SPEED_OPTIONS.map((spd) => (
                        <button
                          key={spd}
                          type="button"
                          onClick={() => setPlaybackRate(spd)}
                          className={`px-2 py-1 rounded border font-mono text-[11px] tabular-nums whitespace-nowrap ${
                            playbackRate === spd
                              ? 'border-teal-500 bg-teal-500/10 text-teal-700 dark:text-teal-300 font-semibold'
                              : 'border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                          }`}
                        >
                          {spd}x
                        </button>
                      ))}

                      <button
                        type="button"
                        disabled={extractingKeyframes || duration <= 0}
                        onClick={() => void handleExtractKeyframes()}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                      >
                        {extractingKeyframes ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Layers className="w-3.5 h-3.5" />
                        )}
                        <span>{extractingKeyframes ? 'Extracting…' : 'Extract Keyframes'}</span>
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* Auto-Extracted Keyframe Thumbnail Strip */}
              {keyframes.length > 0 && (
                <div className="px-4 pb-4 pt-2 border-t border-slate-200 dark:border-slate-800 space-y-2">
                  <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                    Keyframes (click any thumbnail to inspect)
                  </div>
                  <div className="grid grid-cols-4 sm:grid-cols-8 gap-1.5">
                    {keyframes.map((kf) => (
                      <button
                        key={kf.timeSec}
                        type="button"
                        onClick={() => handleSeekTo(kf.timeSec)}
                        className="group relative rounded overflow-hidden border border-slate-200 dark:border-slate-700 hover:border-teal-500 focus:outline-hidden focus:border-teal-500"
                      >
                        <img
                          src={kf.dataUrl}
                          alt={`Frame at ${formatTimecode(kf.timeSec)}`}
                          className="w-full h-12 object-cover block"
                        />
                        <span className="absolute bottom-0 inset-x-0 bg-slate-950/75 text-white font-mono text-[9px] text-center tabular-nums">
                          {formatTimecode(kf.timeSec)}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </section>

            {/* Video Container Metadata Panel */}
            {mediaKind === 'video' && (
              <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4 space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Video Container Metadata (MP4 / MOV / WebM)
                  </h3>
                  {videoMetaLoading && (
                    <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                      <Loader2 className="w-3 h-3 animate-spin" />
                      <span>Parsing atoms…</span>
                    </span>
                  )}
                </div>

                {videoMetaError && (
                  <div className="text-red-600 dark:text-red-400 flex items-center gap-1.5">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>{videoMetaError}</span>
                  </div>
                )}

                {videoMeta && (
                  <div className="space-y-3">
                    {videoMeta.gps && (
                      <div className="p-3 rounded-lg border border-emerald-500/30 bg-emerald-50/70 dark:bg-emerald-950/20 flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="font-semibold text-emerald-800 dark:text-emerald-300">
                            Embedded GPS Atom Found ({videoMeta.gps.sourceAtom})
                          </div>
                          <div className="font-mono text-emerald-700 dark:text-emerald-400 tabular-nums">
                            {videoMeta.gps.latitude.toFixed(6)}, {videoMeta.gps.longitude.toFixed(6)}
                            {videoMeta.gps.altitudeMeters !== undefined
                              ? ` · ${videoMeta.gps.altitudeMeters}m alt`
                              : ''}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            setLocalFocusRequest({
                              lat: videoMeta.gps!.latitude,
                              lng: videoMeta.gps!.longitude,
                              zoom: 18,
                              tileMode: 'satellite',
                              markerId: 'video-meta-gps',
                              nonce: Date.now(),
                            })
                          }
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-600 text-white font-semibold hover:bg-emerald-700 whitespace-nowrap shrink-0"
                        >
                          <MapPin className="w-3.5 h-3.5" />
                          <span>Verify on Satellite</span>
                        </button>
                      </div>
                    )}

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                      <div>
                        <div className="text-[11px] text-slate-500">Format / Brand</div>
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                          {videoMeta.majorBrand || videoMeta.containerFormat}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">Duration</div>
                        <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                          {videoMeta.durationSeconds !== undefined ? `${videoMeta.durationSeconds}s` : '—'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">Recorded (UTC)</div>
                        <div className="font-mono text-slate-900 dark:text-slate-100 truncate tabular-nums">
                          {videoMeta.creationTimeUtc ? videoMeta.creationTimeUtc.slice(0, 19).replace('T', ' ') : '—'}
                        </div>
                      </div>
                      <div>
                        <div className="text-[11px] text-slate-500">Device / Encoder</div>
                        <div className="font-mono text-slate-900 dark:text-slate-100 truncate">
                          {[videoMeta.deviceMake, videoMeta.deviceModel].filter(Boolean).join(' ') ||
                            videoMeta.softwareEncoder ||
                            '—'}
                        </div>
                      </div>
                    </div>

                    {videoMeta.notes.length > 0 && (
                      <div className="space-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                        {videoMeta.notes.map((n, idx) => (
                          <p key={idx}>{n}</p>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </section>
            )}
          </div>

          {/* Right Column: ROI Magnifier + Action Controls + Analysis Output */}
          <div className="xl:col-span-5 space-y-4">
            {/* ROI Magnifier & Analysis Controls */}
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4 space-y-4">
              <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
                <div className="flex items-center gap-2">
                  <Crop className="w-4 h-4 text-teal-600 dark:text-teal-400" />
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    ROI Magnifier &amp; Geolocation Search
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => handleDownloadSnapshot('frame')}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Save Frame</span>
                </button>
              </div>

              {/* Upscaled ROI Preview Canvas */}
              <div className="space-y-2">
                <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-950 min-h-[120px] flex items-center justify-center overflow-hidden p-2">
                  <canvas
                    ref={cropPreviewCanvasRef}
                    className={`max-h-[180px] max-w-full rounded ${hasCropContent ? 'block' : 'hidden'}`}
                  />
                  {!hasCropContent && (
                    <span className="text-xs text-slate-400 text-center px-4">
                      Drag a box over any sign, seat number, logo, or watermark on the frame canvas to magnify it here.
                    </span>
                  )}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                  <label className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={contrastBoost}
                      onChange={(e) => setContrastBoost(e.target.checked)}
                      className="rounded border-slate-300 text-teal-600 focus:ring-teal-500"
                    />
                    <span>Contrast Boost (for faint text/numbers)</span>
                  </label>

                  <div className="flex items-center gap-1">
                    {([2, 3, 4] as const).map((z) => (
                      <button
                        key={z}
                        type="button"
                        onClick={() => setZoomScale(z)}
                        className={`px-2 py-0.5 rounded border font-mono tabular-nums ${
                          zoomScale === z
                            ? 'border-teal-500 bg-teal-500/10 text-teal-700 dark:text-teal-300 font-semibold'
                            : 'border-slate-200 dark:border-slate-700 text-slate-500'
                        }`}
                      >
                        {z}x
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* Analyst Notes */}
              <div>
                <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                  Optional Visual Clues / Notes (sent with frame &amp; crop)
                </label>
                <input
                  type="text"
                  value={userNotes}
                  onChange={(e) => setUserNotes(e.target.value)}
                  placeholder='e.g. "maroon gondola with yellow cable car, seat 3-10"'
                  className="w-full px-3 py-2 text-xs rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-hidden focus:border-teal-500"
                />
              </div>

              {/* Primary Trigger Buttons */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <button
                  type="button"
                  disabled={analyzingMode !== null}
                  onClick={() => void handleRunVisualGeolocation('full')}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2.5 text-xs font-semibold rounded-lg bg-teal-600 text-white hover:bg-teal-700 disabled:opacity-50 whitespace-nowrap"
                >
                  {analyzingMode === 'full' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <Sparkles className="w-3.5 h-3.5" />
                  )}
                  <span>{analyzingMode === 'full' ? 'Searching…' : 'Analyze Frame & Search'}</span>
                </button>

                <button
                  type="button"
                  disabled={analyzingMode !== null || !hasCropContent}
                  onClick={() => void handleRunVisualGeolocation('micro_ocr')}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2.5 text-xs font-semibold rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
                >
                  {analyzingMode === 'micro_ocr' ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <ScanSearch className="w-3.5 h-3.5" />
                  )}
                  <span>{analyzingMode === 'micro_ocr' ? 'Reading Crop…' : 'Micro-OCR on Crop'}</span>
                </button>
              </div>

              {analysisError && (
                <div className="p-3 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50/70 dark:bg-red-950/20 text-xs text-red-700 dark:text-red-300 flex items-start gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                  <span>{analysisError}</span>
                </div>
              )}
            </section>

            {/* Structured Visual Signature */}
            {analysisResult && (
              <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4 space-y-3 text-xs">
                <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-200 dark:border-slate-800">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    Extracted Visual Signature
                  </h3>
                  <span className="font-mono text-[10px] uppercase text-slate-500">
                    {analysisResult.mode === 'micro_ocr' ? 'Micro-OCR Pass' : 'Full Frame Pass'}
                  </span>
                </div>

                {analysisResult.groundingSummary && (
                  <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                    {analysisResult.groundingSummary}
                  </p>
                )}

                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <div className="text-[11px] text-slate-500">Structure / Object</div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {analysisResult.signature.objectType}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">Region Hint</div>
                    <div className="font-semibold text-slate-900 dark:text-slate-100">
                      {analysisResult.signature.candidateRegionHint || 'Unspecified'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">Primary Colors</div>
                    <div className="text-slate-800 dark:text-slate-200">
                      {analysisResult.signature.primaryColors.join(' · ') || '—'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500">Secondary Colors</div>
                    <div className="text-slate-800 dark:text-slate-200">
                      {analysisResult.signature.secondaryColors.join(' · ') || '—'}
                    </div>
                  </div>
                </div>

                {analysisResult.signature.architectureAndMaterials.length > 0 && (
                  <div>
                    <div className="text-[11px] text-slate-500">Architecture &amp; Materials</div>
                    <div className="text-slate-800 dark:text-slate-200">
                      {analysisResult.signature.architectureAndMaterials.join(' · ')}
                    </div>
                  </div>
                )}

                {analysisResult.signature.microTextAndNumbers.length > 0 && (
                  <div className="p-2.5 rounded-lg border border-amber-500/30 bg-amber-50/60 dark:bg-amber-950/20">
                    <div className="text-[11px] font-medium text-amber-800 dark:text-amber-300">
                      Micro-Text / Numbers Detected
                    </div>
                    <div className="font-mono font-semibold text-amber-950 dark:text-amber-200 mt-0.5">
                      {analysisResult.signature.microTextAndNumbers.join('  |  ')}
                    </div>
                  </div>
                )}

                {analysisResult.signature.ocrTranscript && (
                  <div>
                    <div className="text-[11px] text-slate-500">OCR Reading</div>
                    <div className="font-mono text-[11px] text-slate-800 dark:text-slate-200 bg-slate-50 dark:bg-slate-950 p-2 rounded border border-slate-200 dark:border-slate-800">
                      {analysisResult.signature.ocrTranscript}
                    </div>
                  </div>
                )}

                {analysisResult.signature.visibleHandlesOrWatermarks.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11px] text-slate-500">Visible Handles / Watermarks</div>
                    <div className="flex flex-wrap gap-2">
                      {analysisResult.signature.visibleHandlesOrWatermarks.map((handle) => {
                        const cleanHandle = handle.replace(/^@/, '').trim();
                        return onPivotTarget && cleanHandle ? (
                          <button
                            key={handle}
                            type="button"
                            onClick={() => onPivotTarget(cleanHandle, 'username')}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300 font-mono text-[11px] font-semibold hover:bg-blue-500/20"
                          >
                            <span>{handle}</span>
                            <ArrowUpRight className="w-3 h-3" />
                          </button>
                        ) : (
                          <span key={handle} className="font-mono text-slate-800 dark:text-slate-200">
                            {handle}
                          </span>
                        );
                      })}
                    </div>
                  </div>
                )}

                {analysisResult.queriesExecuted.length > 0 && (
                  <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="text-[11px] text-slate-500 mb-1">Descriptive Search Queries Used</div>
                    <ul className="space-y-0.5 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                      {analysisResult.queriesExecuted.map((q) => (
                        <li key={q} className="truncate" title={q}>
                          &bull; {q}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {analysisResult.warnings.length > 0 && (
                  <div className="text-[11px] text-amber-700 dark:text-amber-400">
                    {analysisResult.warnings.join(' ')}
                  </div>
                )}
              </section>
            )}
          </div>
        </div>
      )}

      {/* Candidate Venues + Embedded Side-by-Side Satellite Verification Map */}
      {(analysisResult?.candidates.length || satelliteMarkers.length > 0) ? (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Candidate Venues & Citations */}
          <div className="xl:col-span-5 space-y-4">
            <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Ranked Candidate Venues ({analysisResult?.candidates.length ?? 0})
                </h3>
                {onSendToOpenMap && satelliteMarkers.length > 0 && (
                  <button
                    type="button"
                    onClick={() => handleOpenInMainMap()}
                    className="text-[11px] font-semibold text-blue-600 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
                  >
                    Open in Full OpenMap &rarr;
                  </button>
                )}
              </div>

              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {(analysisResult?.candidates ?? []).length === 0 ? (
                  <div className="p-4 text-xs text-slate-500 dark:text-slate-400">
                    No high-confidence public venue matches were returned. Try zooming onto signage, logos, or a distinctive color pair with the ROI crop tool and running Micro-OCR.
                  </div>
                ) : (
                  (analysisResult?.candidates ?? []).map((cand) => {
                    const hasCoords = typeof cand.lat === 'number' && typeof cand.lng === 'number';
                    const isPinned = pinnedValues?.has(cand.name) ?? false;
                    return (
                      <div key={cand.id} className="p-4 space-y-2 text-xs">
                        <div className="flex items-start justify-between gap-2">
                          <div>
                            <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                              {cand.name}
                            </div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400">
                              {[cand.cityOrRegion, cand.country].filter(Boolean).join(', ') ||
                                'Region unspecified'}
                              {' · '}
                              <span
                                className={`font-semibold uppercase ${
                                  cand.confidence === 'high'
                                    ? 'text-emerald-600 dark:text-emerald-400'
                                    : cand.confidence === 'medium'
                                      ? 'text-amber-600 dark:text-amber-400'
                                      : 'text-slate-500'
                                }`}
                              >
                                {cand.confidence} confidence
                              </span>
                            </div>
                          </div>
                          {hasCoords && (
                            <span className="font-mono text-[10px] text-emerald-700 dark:text-emerald-400 tabular-nums shrink-0">
                              {cand.lat!.toFixed(4)}, {cand.lng!.toFixed(4)}
                            </span>
                          )}
                        </div>

                        {cand.reasoning && (
                          <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                            {cand.reasoning}
                          </p>
                        )}

                        {cand.matchingClues.length > 0 && (
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            Matches: {cand.matchingClues.join(' · ')}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          {hasCoords && (
                            <button
                              type="button"
                              onClick={() => handleFocusCandidate(cand)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-teal-600 text-white font-semibold hover:bg-teal-700 whitespace-nowrap"
                            >
                              <Satellite className="w-3 h-3" />
                              <span>Satellite z18</span>
                            </button>
                          )}
                          {hasCoords && onSendToOpenMap && (
                            <button
                              type="button"
                              onClick={() => handleOpenInMainMap(cand)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-blue-500/30 bg-blue-500/10 text-blue-700 dark:text-blue-300 font-semibold hover:bg-blue-500/20 whitespace-nowrap"
                            >
                              <MapPin className="w-3 h-3" />
                              <span>Full Map</span>
                            </button>
                          )}
                          {onPinObservable && (
                            <button
                              type="button"
                              onClick={() =>
                                onPinObservable({
                                  value: cand.name,
                                  type: 'entity',
                                  relation: 'Visual Geolocation Candidate',
                                  sourceTarget: fileName || 'Visual Frame',
                                  sourceAttribution:
                                    cand.referenceUrl || 'FindMe Visual Geolocation + Grounded Search',
                                  note: [
                                    cand.cityOrRegion,
                                    cand.country,
                                    hasCoords
                                      ? `${cand.lat!.toFixed(5)}, ${cand.lng!.toFixed(5)}`
                                      : '',
                                  ]
                                    .filter(Boolean)
                                    .join(' · '),
                                })
                              }
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                            >
                              {isPinned ? (
                                <Check className="w-3 h-3 text-emerald-500" />
                              ) : (
                                <Bookmark className="w-3 h-3" />
                              )}
                              <span>{isPinned ? 'Saved' : 'Save Venue'}</span>
                            </button>
                          )}
                          {cand.referenceUrl && (
                            <a
                              href={cand.referenceUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-0.5 text-blue-600 dark:text-blue-400 font-medium hover:underline whitespace-nowrap"
                            >
                              <span>Source</span>
                              <ArrowUpRight className="w-3 h-3" />
                            </a>
                          )}
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </section>

            {/* Grounded Web Citations */}
            {(analysisResult?.citations.length ?? 0) > 0 && (
              <section className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4 space-y-2 text-xs">
                <h4 className="font-semibold text-slate-900 dark:text-slate-100">
                  Grounded Web Sources ({analysisResult!.citations.length})
                </h4>
                <div className="space-y-1.5">
                  {analysisResult!.citations.map((cit) => (
                    <a
                      key={cit.url}
                      href={cit.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="flex items-center justify-between gap-2 text-blue-600 dark:text-blue-400 hover:underline"
                    >
                      <span className="truncate">{cit.title}</span>
                      <span className="font-mono text-[10px] text-slate-500 shrink-0">
                        {cit.source}
                      </span>
                    </a>
                  ))}
                </div>
              </section>
            )}
          </div>

          {/* Right: Side-by-Side Free Esri Satellite Verification Map */}
          <div className="xl:col-span-7">
            <UnifiedGeospatialMap
              markers={satelliteMarkers}
              defaultTileMode="satellite"
              zoom={satelliteMarkers.length === 1 ? 17 : 12}
              heightClass="h-[460px]"
              isDark={isDark}
              caption="Satellite Verification (Esri World Imagery · Free / No API Key)"
              showLiveGpsController={false}
              compact
              focusRequest={localFocusRequest}
            />
          </div>
        </div>
      ) : null}
    </div>
  );
};
