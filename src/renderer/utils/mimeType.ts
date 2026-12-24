export function decodeBase64Prefix(base64: string, maxBytes = 512): Uint8Array {
  if (!base64 || maxBytes <= 0) return new Uint8Array(0);
  try {
    const cleaned = base64.replace(/\s+/g, '');
    if (!cleaned) return new Uint8Array(0);

    // Each 4 base64 chars produce up to 3 bytes
    const neededChars = Math.ceil(maxBytes / 3) * 4;
    const prefixLen = Math.min(cleaned.length, neededChars);
    const alignedLen = prefixLen - (prefixLen % 4);
    if (alignedLen <= 0) return new Uint8Array(0);

    const binary = atob(cleaned.slice(0, alignedLen));
    const len = Math.min(binary.length, maxBytes);
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return new Uint8Array(0);
  }
}

function asciiAt(bytes: Uint8Array, offset: number, length: number): string {
  if (offset < 0 || offset + length > bytes.length) return '';
  let out = '';
  for (let i = offset; i < offset + length; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out;
}

function bytesStartWith(bytes: Uint8Array, sig: number[]): boolean {
  if (bytes.length < sig.length) return false;
  for (let i = 0; i < sig.length; i++) {
    if (bytes[i] !== sig[i]) return false;
  }
  return true;
}

function bytesToAsciiLower(bytes: Uint8Array, maxLen = 512): string {
  const len = Math.min(bytes.length, maxLen);
  let out = '';
  for (let i = 0; i < len; i++) {
    out += String.fromCharCode(bytes[i]);
  }
  return out.toLowerCase();
}

const MP4_BRANDS = new Set([
  'isom',
  'iso2',
  'mp41',
  'mp42',
  'avc1',
  'mp71',
  'm4v ',
  '3gp4',
  '3gp5',
  '3gp6',
  'dash',
  'msnv',
]);

export function sniffMimeTypeFromBytes(bytes?: Uint8Array | null): string | null {
  if (!bytes || bytes.length === 0) return null;

  // PDF: %PDF-
  if (bytesStartWith(bytes, [0x25, 0x50, 0x44, 0x46, 0x2d])) {
    return 'application/pdf';
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (bytesStartWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) {
    return 'image/png';
  }

  // JPEG: FF D8 FF
  if (bytesStartWith(bytes, [0xff, 0xd8, 0xff])) {
    return 'image/jpeg';
  }

  // GIF: GIF87a / GIF89a
  if (bytes.length >= 6) {
    const gifHeader = asciiAt(bytes, 0, 6);
    if (gifHeader === 'GIF87a' || gifHeader === 'GIF89a') {
      return 'image/gif';
    }
  }

  // RIFF containers: WebP, WAV, AVI
  if (bytes.length >= 12 && asciiAt(bytes, 0, 4) === 'RIFF') {
    const formType = asciiAt(bytes, 8, 4);
    if (formType === 'WEBP') return 'image/webp';
    if (formType === 'WAVE') return 'audio/wav';
    if (formType === 'AVI ') return 'video/x-msvideo';
  }

  // BMP: 42 4D with length >= 14 and reserved bytes 6..9 all 0x00
  if (
    bytes.length >= 14 &&
    bytes[0] === 0x42 &&
    bytes[1] === 0x4d &&
    bytes[6] === 0x00 &&
    bytes[7] === 0x00 &&
    bytes[8] === 0x00 &&
    bytes[9] === 0x00
  ) {
    return 'image/bmp';
  }

  // ICO: 00 00 01 00
  if (bytesStartWith(bytes, [0x00, 0x00, 0x01, 0x00])) {
    return 'image/x-icon';
  }

  // ISO BMFF: ftyp at offset 4..7
  if (bytes.length >= 12 && asciiAt(bytes, 4, 4) === 'ftyp') {
    const boxSize =
      ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
    const ftypEnd = boxSize >= 12 ? Math.min(bytes.length, boxSize) : bytes.length;
    const brands: string[] = [asciiAt(bytes, 8, 4).toLowerCase()];
    for (let offset = 16; offset + 4 <= ftypEnd; offset += 4) {
      brands.push(asciiAt(bytes, offset, 4).toLowerCase());
    }

    if (brands.some((b) => b === 'avif' || b === 'avis')) {
      return 'image/avif';
    }
    if (brands.some((b) => b === 'qt  ')) {
      return 'video/quicktime';
    }
    if (brands.some((b) => b === 'm4a ' || b === 'm4b ')) {
      return 'audio/mp4';
    }
    if (brands.some((b) => MP4_BRANDS.has(b))) {
      return 'video/mp4';
    }
  }

  // EBML: 1A 45 DF A3 (WebM / Matroska)
  if (bytesStartWith(bytes, [0x1a, 0x45, 0xdf, 0xa3])) {
    const headerAscii = bytesToAsciiLower(bytes, 128);
    if (headerAscii.includes('webm')) return 'video/webm';
    if (headerAscii.includes('matroska')) return 'video/x-matroska';
  }

  // Ogg: OggS
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === 'OggS') {
    const headerRaw = asciiAt(bytes, 0, Math.min(bytes.length, 512));
    if (headerRaw.includes('\x80theora') || headerRaw.includes('fishead')) {
      return 'video/ogg';
    }
    if (headerRaw.includes('OpusHead') || headerRaw.includes('\x01vorbis')) {
      return 'audio/ogg';
    }
    return 'application/ogg';
  }

  // FLAC: fLaC
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === 'fLaC') {
    return 'audio/flac';
  }

  // MP3: ID3 tag or MPEG audio frame sync
  if (
    (bytes.length >= 3 && asciiAt(bytes, 0, 3) === 'ID3') ||
    (bytes.length >= 2 &&
      bytes[0] === 0xff &&
      (bytes[1] === 0xfb || bytes[1] === 0xf3 || bytes[1] === 0xf2))
  ) {
    return 'audio/mpeg';
  }

  // SVG: XML/BOM/whitespace preamble followed by <svg
  try {
    const slice = bytes.subarray(0, Math.min(bytes.length, 512));
    let text = new TextDecoder('utf-8', { fatal: false }).decode(slice);
    // Strip UTF-8 BOM if present
    if (text.charCodeAt(0) === 0xfeff) {
      text = text.slice(1);
    }
    text = text.trimStart();
    if (/^<svg[\s>]/i.test(text)) {
      return 'image/svg+xml';
    }
    // Skip optional XML prolog, comments, and DOCTYPE
    let rest = text;
    let progressed = true;
    while (progressed && rest.length > 0) {
      progressed = false;
      const trimmed = rest.trimStart();
      if (trimmed.length !== rest.length) {
        rest = trimmed;
        progressed = true;
      }
      if (rest.startsWith('<?xml')) {
        const endIdx = rest.indexOf('?>');
        if (endIdx !== -1) {
          rest = rest.slice(endIdx + 2);
          progressed = true;
          continue;
        }
        break;
      }
      if (rest.startsWith('<!--')) {
        const endIdx = rest.indexOf('-->');
        if (endIdx !== -1) {
          rest = rest.slice(endIdx + 3);
          progressed = true;
          continue;
        }
        break;
      }
      if (/^<!DOCTYPE\s+svg\b/i.test(rest)) {
        return 'image/svg+xml';
      }
    }
    if (/^<svg[\s>]/i.test(rest.trimStart())) {
      return 'image/svg+xml';
    }
  } catch {
    // ignore decode issues
  }

  return null;
}

const EXTENSION_MIME_MAP: Record<string, string> = {
  // Images
  png: 'image/png',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  gif: 'image/gif',
  webp: 'image/webp',
  avif: 'image/avif',
  svg: 'image/svg+xml',
  bmp: 'image/bmp',
  ico: 'image/x-icon',
  // Videos
  mp4: 'video/mp4',
  m4v: 'video/mp4',
  webm: 'video/webm',
  ogv: 'video/ogg',
  mov: 'video/quicktime',
  mkv: 'video/x-matroska',
  avi: 'video/x-msvideo',
  // Audio
  mp3: 'audio/mpeg',
  wav: 'audio/wav',
  ogg: 'audio/ogg',
  oga: 'audio/ogg',
  opus: 'audio/ogg',
  m4a: 'audio/mp4',
  flac: 'audio/flac',
  aac: 'audio/aac',
  weba: 'audio/webm',
  // Documents
  pdf: 'application/pdf',
  // Basic text
  txt: 'text/plain',
  json: 'application/json',
  csv: 'text/csv',
  md: 'text/markdown',
};

function getExtension(filename?: string): string {
  if (!filename) return '';
  const base = filename.split(/[\\/]/).pop() || filename;
  const dot = base.lastIndexOf('.');
  if (dot === -1 || dot === base.length - 1) return '';
  return base.slice(dot + 1).toLowerCase();
}

export function inferMimeTypeFromFilename(filename?: string): string | null {
  const ext = getExtension(filename);
  if (!ext) return null;
  return EXTENSION_MIME_MAP[ext] || null;
}

function normalizeDeclaredType(declaredType?: string): string | null {
  if (!declaredType) return null;
  const base = declaredType.split(';')[0].trim().toLowerCase();
  if (!base || base === 'application/octet-stream') return null;
  return base;
}

export function detectFileMimeType(options: {
  bytes?: Uint8Array | null;
  base64?: string | null;
  filename?: string;
  declaredType?: string;
}): string {
  const declared = normalizeDeclaredType(options.declaredType);
  const ext = getExtension(options.filename);
  const sampleBytes =
    options.bytes && options.bytes.length > 0
      ? options.bytes.subarray(0, Math.min(options.bytes.length, 512))
      : options.base64
        ? decodeBase64Prefix(options.base64, 512)
        : null;

  const sniffed = sniffMimeTypeFromBytes(sampleBytes);
  if (sniffed) {
    if (sniffed === 'video/webm' && (declared === 'audio/webm' || ext === 'weba')) {
      return 'audio/webm';
    }
    if (sniffed === 'video/mp4' && (declared === 'audio/mp4' || ext === 'm4a')) {
      return 'audio/mp4';
    }
    if (sniffed === 'application/ogg') {
      if (declared === 'video/ogg' || ext === 'ogv') return 'video/ogg';
      if (declared === 'audio/ogg' || ext === 'ogg' || ext === 'oga' || ext === 'opus') {
        return 'audio/ogg';
      }
      return 'audio/ogg';
    }
    return sniffed;
  }

  if (declared) {
    return declared;
  }

  const fromExt = inferMimeTypeFromFilename(options.filename);
  if (fromExt) {
    return fromExt;
  }

  return 'application/octet-stream';
}
