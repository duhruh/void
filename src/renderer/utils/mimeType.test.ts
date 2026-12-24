import { describe, it, expect } from 'vitest';
import {
  decodeBase64Prefix,
  detectFileMimeType,
  inferMimeTypeFromFilename,
  sniffMimeTypeFromBytes,
} from './mimeType';
import { bytesToBase64 } from './voidDropCrypto';

function makeBytes(values: number[]): Uint8Array {
  return new Uint8Array(values);
}

function asciiBytes(text: string): Uint8Array {
  return new Uint8Array(Array.from(text).map((c) => c.charCodeAt(0)));
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

describe('mimeType utilities', () => {
  describe('decodeBase64Prefix', () => {
    it('decodes prefix bytes and ignores whitespace', () => {
      const original = asciiBytes('%PDF-1.7 hello world');
      const b64 = bytesToBase64(original);
      const spaced = `${b64.slice(0, 4)}\n${b64.slice(4)}`;
      const prefix = decodeBase64Prefix(spaced, 8);
      expect(Array.from(prefix)).toEqual(Array.from(original.slice(0, 8)));
    });

    it('returns empty array on empty or invalid base64', () => {
      expect(decodeBase64Prefix('')).toHaveLength(0);
      expect(decodeBase64Prefix('!!!not-base64!!!')).toHaveLength(0);
    });
  });

  describe('sniffMimeTypeFromBytes', () => {
    it('detects PDF, PNG, JPEG, GIF, WebP, BMP, and ICO', () => {
      expect(sniffMimeTypeFromBytes(asciiBytes('%PDF-1.4'))).toBe('application/pdf');
      expect(sniffMimeTypeFromBytes(makeBytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))).toBe('image/png');
      expect(sniffMimeTypeFromBytes(makeBytes([0xff, 0xd8, 0xff, 0xe0]))).toBe('image/jpeg');
      expect(sniffMimeTypeFromBytes(asciiBytes('GIF89a'))).toBe('image/gif');
      expect(sniffMimeTypeFromBytes(asciiBytes('GIF87a'))).toBe('image/gif');
      expect(sniffMimeTypeFromBytes(asciiBytes('RIFF\x00\x00\x00\x00WEBP'))).toBe('image/webp');
      expect(sniffMimeTypeFromBytes(makeBytes([0x42, 0x4d, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36, 0x00, 0x00, 0x00]))).toBe('image/bmp');
      expect(sniffMimeTypeFromBytes(makeBytes([0x00, 0x00, 0x01, 0x00, 0x01, 0x00]))).toBe('image/x-icon');
    });

    it('detects ISO BMFF variants (AVIF, MP4, MOV, M4A)', () => {
      const ftyp = (major: string, compat = '') =>
        concatBytes(
          makeBytes([0x00, 0x00, 0x00, 16 + compat.length]),
          asciiBytes('ftyp'),
          asciiBytes(major),
          makeBytes([0x00, 0x00, 0x00, 0x00]),
          asciiBytes(compat)
        );

      expect(sniffMimeTypeFromBytes(ftyp('avif'))).toBe('image/avif');
      expect(sniffMimeTypeFromBytes(ftyp('mif1', 'avif'))).toBe('image/avif');
      expect(sniffMimeTypeFromBytes(ftyp('qt  '))).toBe('video/quicktime');
      expect(sniffMimeTypeFromBytes(ftyp('M4A '))).toBe('audio/mp4');
      expect(sniffMimeTypeFromBytes(ftyp('isom', 'mp42'))).toBe('video/mp4');
    });

    it('detects WebM, MKV, Ogg, FLAC, MP3, WAV, and AVI', () => {
      expect(sniffMimeTypeFromBytes(concatBytes(makeBytes([0x1a, 0x45, 0xdf, 0xa3]), asciiBytes('\x42\x82\x84webm')))).toBe('video/webm');
      expect(sniffMimeTypeFromBytes(concatBytes(makeBytes([0x1a, 0x45, 0xdf, 0xa3]), asciiBytes('\x42\x82\x88matroska')))).toBe('video/x-matroska');
      expect(sniffMimeTypeFromBytes(asciiBytes('OggS\x00\x02\x00\x00fishead'))).toBe('video/ogg');
      expect(sniffMimeTypeFromBytes(asciiBytes('OggS\x00\x02\x00\x00OpusHead'))).toBe('audio/ogg');
      expect(sniffMimeTypeFromBytes(asciiBytes('OggS\x00\x02\x00\x00\x00\x00\x00'))).toBe('application/ogg');
      expect(sniffMimeTypeFromBytes(asciiBytes('fLaC\x00\x00\x00\x22'))).toBe('audio/flac');
      expect(sniffMimeTypeFromBytes(asciiBytes('ID3\x04\x00\x00'))).toBe('audio/mpeg');
      expect(sniffMimeTypeFromBytes(makeBytes([0xff, 0xfb, 0x90, 0x64]))).toBe('audio/mpeg');
      expect(sniffMimeTypeFromBytes(asciiBytes('RIFF\x00\x00\x00\x00WAVE'))).toBe('audio/wav');
      expect(sniffMimeTypeFromBytes(asciiBytes('RIFF\x00\x00\x00\x00AVI '))).toBe('video/x-msvideo');
    });

    it('detects SVG with or without BOM, XML prolog, comments, or DOCTYPE', () => {
      expect(sniffMimeTypeFromBytes(asciiBytes('<svg xmlns="http://www.w3.org/2000/svg"></svg>'))).toBe('image/svg+xml');
      expect(sniffMimeTypeFromBytes(new TextEncoder().encode('\uFEFF\n<?xml version="1.0"?><!-- comment --><svg viewBox="0 0 10 10"/>'))).toBe('image/svg+xml');
      expect(sniffMimeTypeFromBytes(asciiBytes('<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "x"><svg></svg>'))).toBe('image/svg+xml');
      expect(sniffMimeTypeFromBytes(asciiBytes('<html><body>not svg</body></html>'))).toBeNull();
    });
  });

  describe('inferMimeTypeFromFilename', () => {
    it('maps common media, pdf, and text extensions case-insensitively', () => {
      expect(inferMimeTypeFromFilename('photo.JPG')).toBe('image/jpeg');
      expect(inferMimeTypeFromFilename('clip.MOV')).toBe('video/quicktime');
      expect(inferMimeTypeFromFilename('song.FLAC')).toBe('audio/flac');
      expect(inferMimeTypeFromFilename('doc.PDF')).toBe('application/pdf');
      expect(inferMimeTypeFromFilename('notes.md')).toBe('text/markdown');
      expect(inferMimeTypeFromFilename('noext')).toBeNull();
    });
  });

  describe('detectFileMimeType', () => {
    it('prefers sniffed magic bytes over declaredType and filename extension', () => {
      const pngBytes = makeBytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
      expect(
        detectFileMimeType({
          bytes: pngBytes,
          filename: 'disguised.txt',
          declaredType: 'text/plain',
        })
      ).toBe('image/png');
    });

    it('refines container types using declaredType or filename extension', () => {
      const webmBytes = concatBytes(makeBytes([0x1a, 0x45, 0xdf, 0xa3]), asciiBytes('\x42\x82\x84webm'));
      expect(detectFileMimeType({ bytes: webmBytes, filename: 'track.weba' })).toBe('audio/webm');

      const mp4Bytes = concatBytes(makeBytes([0x00, 0x00, 0x00, 16]), asciiBytes('ftypisom\x00\x00\x00\x00'));
      expect(detectFileMimeType({ bytes: mp4Bytes, declaredType: 'audio/mp4; codecs="mp4a.40.2"' })).toBe('audio/mp4');

      const oggBytes = asciiBytes('OggS\x00\x02\x00\x00\x00\x00');
      expect(detectFileMimeType({ bytes: oggBytes, filename: 'video.ogv' })).toBe('video/ogg');
      expect(detectFileMimeType({ bytes: oggBytes, filename: 'unknown.bin' })).toBe('audio/ogg');
    });

    it('supports base64 prefix sniffing when bytes are not provided', () => {
      const pdfB64 = bytesToBase64(asciiBytes('%PDF-1.7\n1 0 obj'));
      expect(detectFileMimeType({ base64: pdfB64, filename: 'secret' })).toBe('application/pdf');
    });

    it('falls back to non-generic declaredType, then extension, then octet-stream', () => {
      const unknown = makeBytes([0x01, 0x02, 0x03, 0x04]);
      expect(
        detectFileMimeType({
          bytes: unknown,
          declaredType: 'image/webp; charset=binary',
          filename: 'file.bin',
        })
      ).toBe('image/webp');
      expect(
        detectFileMimeType({
          bytes: unknown,
          declaredType: 'application/octet-stream',
          filename: 'clip.mp4',
        })
      ).toBe('video/mp4');
      expect(
        detectFileMimeType({
          bytes: unknown,
          declaredType: '',
          filename: 'blob',
        })
      ).toBe('application/octet-stream');
    });
  });
});
