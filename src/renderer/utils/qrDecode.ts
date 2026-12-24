import jsQR from 'jsqr';

interface BarcodeDetectorLike {
  detect(source: CanvasImageSource): Promise<Array<{ rawValue?: string }>>;
}

declare global {
  interface Window {
    BarcodeDetector?: new (opts?: { formats?: string[] }) => BarcodeDetectorLike;
  }
}

const MAX_CANVAS_SIDE = 1600;
const DOWNSCALE_TARGETS = [1024, 640, 420];

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

async function loadImageSource(blob: Blob): Promise<{
  source: CanvasImageSource;
  width: number;
  height: number;
  cleanup: () => void;
} | null> {
  // Prefer createImageBitmap when available (handles EXIF orientation in Chromium)
  if (typeof createImageBitmap === 'function' && blob.type !== 'image/svg+xml') {
    try {
      const bitmap = await createImageBitmap(blob);
      if (bitmap.width > 0 && bitmap.height > 0) {
        return {
          source: bitmap,
          width: bitmap.width,
          height: bitmap.height,
          cleanup: () => {
            if (typeof bitmap.close === 'function') {
              bitmap.close();
            }
          },
        };
      }
      if (typeof bitmap.close === 'function') bitmap.close();
    } catch {
      // Fall through to <img> loader
    }
  }

  const objectUrl = URL.createObjectURL(blob);
  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const el = new Image();
      el.onload = () => resolve(el);
      el.onerror = () => reject(new Error('Failed to load image for QR decoding.'));
      el.src = objectUrl;
    });

    const width = img.naturalWidth || img.width || (blob.type === 'image/svg+xml' ? 512 : 0);
    const height = img.naturalHeight || img.height || (blob.type === 'image/svg+xml' ? 512 : 0);
    if (!width || !height) {
      URL.revokeObjectURL(objectUrl);
      return null;
    }

    return {
      source: img,
      width,
      height,
      cleanup: () => URL.revokeObjectURL(objectUrl),
    };
  } catch (err) {
    URL.revokeObjectURL(objectUrl);
    throw err;
  }
}

function buildPaddedCanvas(
  source: CanvasImageSource,
  srcWidth: number,
  srcHeight: number,
  background: '#ffffff' | '#000000',
  maxSide = MAX_CANVAS_SIDE,
  upscaleSmall = false
): HTMLCanvasElement | null {
  let drawW = srcWidth;
  let drawH = srcHeight;

  if (upscaleSmall && Math.max(drawW, drawH) < 300) {
    drawW *= 2;
    drawH *= 2;
  }

  const scale = Math.min(1, maxSide / Math.max(drawW, drawH));
  if (scale < 1) {
    drawW = Math.max(1, Math.round(drawW * scale));
    drawH = Math.max(1, Math.round(drawH * scale));
  }

  const pad = Math.max(32, Math.round(Math.min(drawW, drawH) * 0.08));
  const canvas = document.createElement('canvas');
  canvas.width = drawW + pad * 2;
  canvas.height = drawH + pad * 2;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;

  ctx.fillStyle = background;
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  if (upscaleSmall && Math.max(srcWidth, srcHeight) < 300) {
    ctx.imageSmoothingEnabled = false;
  }
  ctx.drawImage(source, pad, pad, drawW, drawH);
  return canvas;
}

function getCanvasImageData(canvas: HTMLCanvasElement): ImageData | null {
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;
  return ctx.getImageData(0, 0, canvas.width, canvas.height);
}

function tryJsQr(imageData: ImageData): string | null {
  const result = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: 'attemptBoth',
  });
  return result?.data || null;
}

function resizeCanvas(src: HTMLCanvasElement, maxSide: number): HTMLCanvasElement | null {
  const maxDim = Math.max(src.width, src.height);
  if (maxDim <= maxSide) return null;
  const scale = maxSide / maxDim;
  const w = Math.max(1, Math.round(src.width * scale));
  const h = Math.max(1, Math.round(src.height * scale));
  const out = document.createElement('canvas');
  out.width = w;
  out.height = h;
  const ctx = out.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, w, h);
  ctx.drawImage(src, 0, 0, w, h);
  return out;
}

/**
 * Computes Otsu's global threshold and returns a crisp high-contrast B&W copy of ImageData
 * to recover low-contrast, gray, or glare-washed QR screenshots/photos.
 */
function otsuBinarize(src: ImageData): ImageData {
  const { data, width, height } = src;
  const totalPixels = width * height;
  const histogram = new Uint32Array(256);
  const gray = new Uint8Array(totalPixels);

  for (let i = 0; i < totalPixels; i++) {
    const idx = i * 4;
    const lum = Math.round(0.299 * data[idx] + 0.587 * data[idx + 1] + 0.114 * data[idx + 2]);
    gray[i] = lum;
    histogram[lum]++;
  }

  let sum = 0;
  for (let t = 0; t < 256; t++) {
    sum += t * histogram[t];
  }

  let sumB = 0;
  let wB = 0;
  let maxVariance = -1;
  let threshold = 128;

  for (let t = 0; t < 256; t++) {
    wB += histogram[t];
    if (wB === 0) continue;
    const wF = totalPixels - wB;
    if (wF === 0) break;
    sumB += t * histogram[t];
    const mB = sumB / wB;
    const mF = (sum - sumB) / wF;
    const variance = wB * wF * (mB - mF) * (mB - mF);
    if (variance > maxVariance) {
      maxVariance = variance;
      threshold = t;
    }
  }

  const out = new Uint8ClampedArray(data.length);
  for (let i = 0; i < totalPixels; i++) {
    const v = gray[i] >= threshold ? 255 : 0;
    const idx = i * 4;
    out[idx] = v;
    out[idx + 1] = v;
    out[idx + 2] = v;
    out[idx + 3] = 255;
  }

  return new ImageData(out, width, height);
}

function cropCenterSquare(src: HTMLCanvasElement, ratio: number): HTMLCanvasElement | null {
  const side = Math.round(Math.min(src.width, src.height) * ratio);
  if (side < 48) return null;
  const sx = Math.round((src.width - side) / 2);
  const sy = Math.round((src.height - side) / 2);
  const pad = Math.max(24, Math.round(side * 0.08));
  const out = document.createElement('canvas');
  out.width = side + pad * 2;
  out.height = side + pad * 2;
  const ctx = out.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, out.width, out.height);
  ctx.drawImage(src, sx, sy, side, side, pad, pad, side, side);
  return out;
}

async function tryBarcodeDetector(canvas: HTMLCanvasElement): Promise<string | null> {
  if (typeof window === 'undefined' || !window.BarcodeDetector) return null;
  try {
    const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
    const hits = await detector.detect(canvas);
    const val = hits.find((h) => h.rawValue)?.rawValue;
    return val || null;
  } catch {
    return null;
  }
}

/**
 * Decodes a QR code string from an image Blob (File, pasted clipboard image, dragged file, etc.).
 * Runs 100% locally offline using a multi-pass pipeline:
 *   1. Main-process ZXing-C++ WASM on raw image bytes (best for photos, EXIF, skew, dense QRs)
 *   2. Normalized white/black-composited padded canvases via BarcodeDetector & ZXing-C++ RGBA
 *      (fixes transparent PNGs and zero-margin tightly cropped snips)
 *   3. Multi-pass jsQR fallback (downscale pyramid, small-image upscale, Otsu threshold, center crop)
 */
export async function decodeQrFromImageBlob(blob: Blob): Promise<string | null> {
  // Pass 1: Send raw encoded bytes to main-process ZXing-C++ decoder
  if (typeof window !== 'undefined' && window.totp?.decodeQrImage) {
    try {
      const arrayBuf = await blob.arrayBuffer();
      const base64 = arrayBufferToBase64(arrayBuf);
      const rawHit = await window.totp.decodeQrImage(base64);
      if (rawHit) return rawHit;
    } catch {
      // Fall through to canvas normalization passes
    }
  }

  // Pass 2: Load & normalize onto quiet-zone-padded white and black canvases
  const loaded = await loadImageSource(blob);
  if (!loaded) return null;

  try {
    const { source, width, height } = loaded;
    const whiteCanvas = buildPaddedCanvas(source, width, height, '#ffffff', MAX_CANVAS_SIDE, true);
    const blackCanvas = buildPaddedCanvas(source, width, height, '#000000', MAX_CANVAS_SIDE, true);

    if (whiteCanvas) {
      const nativeHit = await tryBarcodeDetector(whiteCanvas);
      if (nativeHit) return nativeHit;
    }

    const whiteData = whiteCanvas ? getCanvasImageData(whiteCanvas) : null;
    const blackData = blackCanvas ? getCanvasImageData(blackCanvas) : null;

    if (typeof window !== 'undefined' && window.totp?.decodeQrRgba) {
      if (whiteData) {
        try {
          const hit = await window.totp.decodeQrRgba(
            new Uint8Array(whiteData.data.buffer, whiteData.data.byteOffset, whiteData.data.byteLength),
            whiteData.width,
            whiteData.height
          );
          if (hit) return hit;
        } catch {
          // continue
        }
      }
      if (blackData) {
        try {
          const hit = await window.totp.decodeQrRgba(
            new Uint8Array(blackData.data.buffer, blackData.data.byteOffset, blackData.data.byteLength),
            blackData.width,
            blackData.height
          );
          if (hit) return hit;
        } catch {
          // continue
        }
      }
    }

    // Pass 3: Multi-pass jsQR fallback
    if (whiteData) {
      const hit = tryJsQr(whiteData);
      if (hit) return hit;
    }

    if (whiteCanvas) {
      for (const targetSize of DOWNSCALE_TARGETS) {
        const scaled = resizeCanvas(whiteCanvas, targetSize);
        if (!scaled) continue;
        const scaledData = getCanvasImageData(scaled);
        if (scaledData) {
          const hit = tryJsQr(scaledData);
          if (hit) return hit;
        }
      }
    }

    if (blackData) {
      const hit = tryJsQr(blackData);
      if (hit) return hit;
    }

    if (whiteData) {
      const otsuHit = tryJsQr(otsuBinarize(whiteData));
      if (otsuHit) return otsuHit;
    }

    if (whiteCanvas) {
      for (const ratio of [0.8, 0.6]) {
        const cropped = cropCenterSquare(whiteCanvas, ratio);
        if (!cropped) continue;
        const cropData = getCanvasImageData(cropped);
        if (cropData) {
          const hit = tryJsQr(cropData);
          if (hit) return hit;
        }
      }
    }

    return null;
  } finally {
    loaded.cleanup();
  }
}

/**
 * Captures the current frame from a live video element onto a white-backed canvas
 * and attempts QR decoding (with automatic 640px downscale pass for HD/4K webcams).
 */
export function decodeQrFromVideoFrame(
  video: HTMLVideoElement,
  canvas: HTMLCanvasElement
): string | null {
  if (!video.videoWidth || !video.videoHeight) return null;
  canvas.width = video.videoWidth;
  canvas.height = video.videoHeight;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;

  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const hit = tryJsQr(imageData);
  if (hit) return hit;

  if (video.videoWidth > 900) {
    const scaled = resizeCanvas(canvas, 640);
    if (scaled) {
      const scaledData = getCanvasImageData(scaled);
      if (scaledData) {
        return tryJsQr(scaledData);
      }
    }
  }

  return null;
}
