import { describe, it, expect } from 'vitest';
import { encodeQrMatrix, getQrSvgPathData, renderQrSvg } from './qrCode';

function assertFinderPattern(modules: boolean[][], topR: number, leftC: number): void {
  for (let dr = 0; dr < 7; dr++) {
    for (let dc = 0; dc < 7; dc++) {
      const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      expect(modules[topR + dr][leftC + dc]).toBe(isBorder || isCenter);
    }
  }
}

describe('qrCode (zero-dependency SVG encoder)', () => {
  it('encodes short payloads into valid version 1 matrix with finder, timing, and dark modules', () => {
    const qr = encodeQrMatrix('hello', 'M');
    expect(qr.version).toBe(1);
    expect(qr.size).toBe(21);
    expect(qr.modules).toHaveLength(21);

    // Three finder patterns
    assertFinderPattern(qr.modules, 0, 0);
    assertFinderPattern(qr.modules, 0, qr.size - 7);
    assertFinderPattern(qr.modules, qr.size - 7, 0);

    // Timing patterns (row 6 and col 6 between separators)
    for (let i = 8; i <= qr.size - 9; i++) {
      expect(qr.modules[6][i]).toBe(i % 2 === 0);
      expect(qr.modules[i][6]).toBe(i % 2 === 0);
    }

    // Always-dark module at (4*version + 9, 8)
    expect(qr.modules[4 * qr.version + 9][8]).toBe(true);
  });

  it('encodes realistic Void Drop URLs with and without API key fragments', () => {
    const urlWithoutKey =
      'https://duhruh.me/void/drop.html#void-52b64-default-rtdb.firebaseio.com.' +
      '0123456789abcdef0123456789abcdef.' +
      'a'.repeat(64);
    const qrL = encodeQrMatrix(urlWithoutKey, 'L');
    expect(qrL.version).toBeGreaterThanOrEqual(7);
    expect(qrL.version).toBeLessThanOrEqual(14);
    expect(qrL.size).toBe(qrL.version * 4 + 17);
    assertFinderPattern(qrL.modules, 0, 0);
    assertFinderPattern(qrL.modules, 0, qrL.size - 7);
    assertFinderPattern(qrL.modules, qrL.size - 7, 0);

    const urlWithKey = `${urlWithoutKey}&k=AIzaSyDummyKeyForQrCapacityTest1234567890`;
    const qrWithKeyL = encodeQrMatrix(urlWithKey, 'L');
    const qrWithKeyM = encodeQrMatrix(urlWithKey, 'M');
    expect(qrWithKeyL.version).toBeLessThanOrEqual(14);
    expect(qrWithKeyM.version).toBeLessThanOrEqual(14);
    expect(qrWithKeyM.version).toBeGreaterThanOrEqual(qrWithKeyL.version);
  });

  it('renders deterministic, self-contained SVG markup with quiet zone and escaped title', () => {
    const text = 'https://duhruh.me/void/drop.html#127.0.0.1:8787.abcdef0123456789.' + 'f'.repeat(64);
    const svg1 = renderQrSvg(text, { size: 180, margin: 4, ecLevel: 'L', title: 'Drop <QR> "1"' });
    const svg2 = renderQrSvg(text, { size: 180, margin: 4, ecLevel: 'L', title: 'Drop <QR> "1"' });
    expect(svg1).toBe(svg2);

    expect(svg1).toContain('<svg xmlns="http://www.w3.org/2000/svg"');
    expect(svg1).toContain('width="180" height="180"');
    expect(svg1).toContain('<title>Drop &lt;QR&gt; &quot;1&quot;</title>');
    expect(svg1).toContain('<rect width=');
    expect(svg1).toContain('<path d="M');

    const matrix = encodeQrMatrix(text, 'L');
    const pathData = getQrSvgPathData(matrix.modules, 4);
    expect(pathData.length).toBeGreaterThan(100);
    expect(svg1).toContain(`viewBox="0 0 ${matrix.size + 8} ${matrix.size + 8}"`);
  });

  it('handles UTF-8 input and rejects oversized payloads clearly', () => {
    const utf8 = encodeQrMatrix('Void Drop 🔐 handoff', 'M');
    expect(utf8.version).toBeGreaterThanOrEqual(1);

    expect(() => encodeQrMatrix('x'.repeat(600), 'L')).toThrow(/too long/i);
    expect(() => encodeQrMatrix('x'.repeat(400), 'M')).toThrow(/too long/i);
  });
});
