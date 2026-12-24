// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { decodeQrFromImageBlob } from './qrDecode';

describe('decodeQrFromImageBlob multi-pass pipeline', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (window as any).totp = undefined;
  });

  it('returns immediately when main-process ZXing raw image decoder succeeds', async () => {
    const expected = 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
    const decodeQrImage = vi.fn().mockResolvedValue(expected);
    const decodeQrRgba = vi.fn();
    (window as any).totp = { decodeQrImage, decodeQrRgba };

    const blob = new Blob([new Uint8Array([137, 80, 78, 71])], { type: 'image/png' });
    const result = await decodeQrFromImageBlob(blob);

    expect(result).toBe(expected);
    expect(decodeQrImage).toHaveBeenCalledTimes(1);
    expect(decodeQrRgba).not.toHaveBeenCalled();
  });

  it('falls through to canvas-normalized RGBA ZXing pass when raw pass returns null', async () => {
    const expected = 'otpauth://totp/Transparent:alice?secret=JBSWY3DPEHPK3PXP';
    const decodeQrImage = vi.fn().mockResolvedValue(null);
    const decodeQrRgba = vi.fn().mockResolvedValue(expected);
    (window as any).totp = { decodeQrImage, decodeQrRgba };

    // Stub Image + URL.createObjectURL + Canvas 2D context in jsdom
    const origCreateObjectUrl = URL.createObjectURL;
    const origRevokeObjectUrl = URL.revokeObjectURL;
    URL.createObjectURL = vi.fn(() => 'blob:mock');
    URL.revokeObjectURL = vi.fn();

    const origImage = globalThis.Image;
    class MockImage {
      naturalWidth = 100;
      naturalHeight = 100;
      width = 100;
      height = 100;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      set src(_v: string) {
        queueMicrotask(() => this.onload?.());
      }
    }
    globalThis.Image = MockImage as any;

    const origGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = vi.fn(function (this: HTMLCanvasElement) {
      return {
        fillStyle: '',
        imageSmoothingEnabled: true,
        fillRect: vi.fn(),
        drawImage: vi.fn(),
        getImageData: () => ({
          data: new Uint8ClampedArray(this.width * this.height * 4).fill(255),
          width: this.width,
          height: this.height,
        }),
      } as any;
    });

    try {
      const blob = new Blob([new Uint8Array([1, 2, 3, 4])], { type: 'image/png' });
      const result = await decodeQrFromImageBlob(blob);

      expect(result).toBe(expected);
      expect(decodeQrImage).toHaveBeenCalledTimes(1);
      expect(decodeQrRgba).toHaveBeenCalledTimes(1);
      // Verify small-image 2x upscale (100px -> 200px) + quiet-zone padding (32px*2 = 64px) => 264px
      expect(decodeQrRgba.mock.calls[0][1]).toBe(264);
      expect(decodeQrRgba.mock.calls[0][2]).toBe(264);
    } finally {
      URL.createObjectURL = origCreateObjectUrl;
      URL.revokeObjectURL = origRevokeObjectUrl;
      globalThis.Image = origImage;
      HTMLCanvasElement.prototype.getContext = origGetContext;
    }
  });
});
