import * as fs from 'fs';
import { prepareZXingModule, readBarcodes, type ReaderOptions } from 'zxing-wasm/reader';

const MAX_IMAGE_BUFFER_BYTES = 25 * 1024 * 1024; // 25 MiB
const MAX_RGBA_DIMENSION = 4096;

const QR_READER_OPTIONS: ReaderOptions = {
  formats: ['QRCode'],
  tryHarder: true,
  tryRotate: true,
  tryInvert: true,
  tryDownscale: true,
  tryDenoise: true,
  maxNumberOfSymbols: 1,
};

let initPromise: Promise<void> | null = null;

/**
 * Initializes the ZXing-C++ WebAssembly reader strictly from the local bundled
 * `zxing_reader.wasm` file so it NEVER attempts a network fetch.
 */
function ensureZXingInitialized(): Promise<void> {
  if (!initPromise) {
    initPromise = (async () => {
      const wasmPath = require.resolve('zxing-wasm/reader/zxing_reader.wasm');
      const wasmBuf = fs.readFileSync(wasmPath);
      const wasmBinary = wasmBuf.buffer.slice(
        wasmBuf.byteOffset,
        wasmBuf.byteOffset + wasmBuf.byteLength
      ) as ArrayBuffer;
      await prepareZXingModule({
        overrides: { wasmBinary },
        fireImmediately: true,
      });
    })();
    initPromise.catch(() => {
      // Allow retry if a transient failure happened
      initPromise = null;
    });
  }
  return initPromise;
}

/**
 * Decodes a QR code from raw encoded image bytes (PNG, JPEG, WebP, GIF, BMP, etc.)
 * using ZXing-C++ WASM in the main process (100% offline, CSP-safe).
 */
export async function decodeQrFromImageBuffer(
  imageBytes: Uint8Array | Buffer
): Promise<string | null> {
  if (!imageBytes || imageBytes.byteLength === 0) {
    return null;
  }
  if (imageBytes.byteLength > MAX_IMAGE_BUFFER_BYTES) {
    throw new Error('QR image exceeds the 25 MB size limit.');
  }

  await ensureZXingInitialized();

  const view =
    imageBytes instanceof Uint8Array
      ? imageBytes
      : new Uint8Array(imageBytes);

  try {
    const results = await readBarcodes(view, QR_READER_OPTIONS);
    const hit = results.find((r) => r.isValid && r.text);
    return hit ? hit.text : null;
  } catch {
    return null;
  }
}

/**
 * Decodes a QR code from raw RGBA pixel data (e.g. canvas-composited/padded images
 * fixing transparent PNGs and tightly cropped screenshots).
 */
export async function decodeQrFromRgba(
  rgba: Uint8Array,
  width: number,
  height: number
): Promise<string | null> {
  if (
    !rgba ||
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0
  ) {
    return null;
  }
  if (width > MAX_RGBA_DIMENSION || height > MAX_RGBA_DIMENSION) {
    throw new Error(`QR image dimensions exceed maximum (${MAX_RGBA_DIMENSION}x${MAX_RGBA_DIMENSION}).`);
  }
  const expectedLength = width * height * 4;
  if (rgba.byteLength !== expectedLength) {
    throw new Error('Invalid RGBA buffer length for given dimensions.');
  }

  await ensureZXingInitialized();

  // Construct an ImageData-shaped object accepted by zxing-wasm/reader in Node
  const clamped = new Uint8ClampedArray(rgba.buffer, rgba.byteOffset, rgba.byteLength);
  const imageData = {
    data: clamped,
    width,
    height,
    colorSpace: 'srgb' as const,
  } as ImageData;

  try {
    const results = await readBarcodes(imageData, QR_READER_OPTIONS);
    const hit = results.find((r) => r.isValid && r.text);
    return hit ? hit.text : null;
  } catch {
    return null;
  }
}
