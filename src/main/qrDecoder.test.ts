import { describe, it, expect } from 'vitest';
import QRCode from 'qrcode';
import { decodeQrFromImageBuffer, decodeQrFromRgba } from './qrDecoder';
import { encodeGoogleAuthMigrationUris } from './googleAuthMigration';

function renderQrToRgba(
  text: string,
  options: {
    margin?: number;
    scale?: number;
    transparentBg?: boolean;
    invert?: boolean;
    rotate90?: boolean;
  } = {}
): { data: Uint8Array; width: number; height: number } {
  const { margin = 2, scale = 5, transparentBg = false, invert = false, rotate90 = false } = options;
  const qr = QRCode.create(text, { errorCorrectionLevel: 'M' });
  const modules = qr.modules.size;
  const totalModules = modules + margin * 2;
  const width = totalModules * scale;
  const height = width;
  const data = new Uint8Array(width * height * 4);

  const bgR = invert ? 0 : 255;
  const bgG = invert ? 0 : 255;
  const bgB = invert ? 0 : 255;
  const bgA = transparentBg ? 0 : 255;
  const fgR = invert ? 255 : 0;
  const fgG = invert ? 255 : 0;
  const fgB = invert ? 255 : 0;

  for (let i = 0; i < width * height; i++) {
    const idx = i * 4;
    data[idx] = bgR;
    data[idx + 1] = bgG;
    data[idx + 2] = bgB;
    data[idx + 3] = bgA;
  }

  for (let my = 0; my < modules; my++) {
    for (let mx = 0; mx < modules; mx++) {
      if (!qr.modules.get(mx, my)) continue;
      const rx = rotate90 ? modules - 1 - my : mx;
      const ry = rotate90 ? mx : my;
      for (let dy = 0; dy < scale; dy++) {
        for (let dx = 0; dx < scale; dx++) {
          const px = (rx + margin) * scale + dx;
          const py = (ry + margin) * scale + dy;
          const idx = (py * width + px) * 4;
          data[idx] = fgR;
          data[idx + 1] = fgG;
          data[idx + 2] = fgB;
          data[idx + 3] = 255;
        }
      }
    }
  }

  return { data, width, height };
}

describe('Main-process ZXing-C++ QR decoder (offline WASM)', () => {
  const sampleTotp =
    'otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30';

  it('decodes standard otpauth://totp PNG buffer', async () => {
    const pngBuf = await QRCode.toBuffer(sampleTotp, { errorCorrectionLevel: 'M', margin: 2, width: 320 });
    expect(await decodeQrFromImageBuffer(pngBuf)).toBe(sampleTotp);
  });

  it('decodes dense 10-account Google Authenticator migration PNG (Version 25+)', async () => {
    const uris = Array.from(
      { length: 10 },
      (_, i) =>
        `otpauth://totp/Service${i}:alice.${i}%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Service${i}`
    );
    const migUri = encodeGoogleAuthMigrationUris(uris, 10).migrationUris[0];
    const pngBuf = await QRCode.toBuffer(migUri, { errorCorrectionLevel: 'M', margin: 2, width: 640 });
    expect(await decodeQrFromImageBuffer(pngBuf)).toBe(migUri);
  });

  it('decodes zero-margin tightly cropped QR PNG', async () => {
    const pngBuf = await QRCode.toBuffer(sampleTotp, { errorCorrectionLevel: 'M', margin: 0, width: 320 });
    expect(await decodeQrFromImageBuffer(pngBuf)).toBe(sampleTotp);
  });

  it('decodes white-composited transparent black-on-clear QR RGBA buffer', async () => {
    const raw = renderQrToRgba(sampleTotp, { transparentBg: true, margin: 2, scale: 5 });
    // Simulate white background compositing (as done by qrDecode.ts in the renderer)
    for (let i = 0; i < raw.width * raw.height; i++) {
      const idx = i * 4;
      if (raw.data[idx + 3] === 0) {
        raw.data[idx] = 255;
        raw.data[idx + 1] = 255;
        raw.data[idx + 2] = 255;
        raw.data[idx + 3] = 255;
      }
    }
    expect(await decodeQrFromRgba(raw.data, raw.width, raw.height)).toBe(sampleTotp);
  });

  it('decodes inverted dark-mode (white-on-black) QR RGBA buffer', async () => {
    const inv = renderQrToRgba(sampleTotp, { invert: true, margin: 2, scale: 5 });
    expect(await decodeQrFromRgba(inv.data, inv.width, inv.height)).toBe(sampleTotp);
  });

  it('decodes 90-degree rotated QR RGBA buffer', async () => {
    const rot = renderQrToRgba(sampleTotp, { rotate90: true, margin: 2, scale: 5 });
    expect(await decodeQrFromRgba(rot.data, rot.width, rot.height)).toBe(sampleTotp);
  });

  it('returns null cleanly for blank non-QR image', async () => {
    const blank = new Uint8Array(128 * 128 * 4).fill(255);
    expect(await decodeQrFromRgba(blank, 128, 128)).toBeNull();
    expect(await decodeQrFromImageBuffer(Buffer.alloc(0))).toBeNull();
  });
});
