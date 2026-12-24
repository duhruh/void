// @vitest-environment jsdom
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';

const DROP_HTML_PATH = path.resolve(process.cwd(), 'docs/drop.html');

function loadDropPage() {
  const html = fs.readFileSync(DROP_HTML_PATH, 'utf-8');
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  if (!scriptMatch) {
    throw new Error('Could not find inline <script> in docs/drop.html');
  }
  const styleMatch = html.match(/<style>([\s\S]*?)<\/style>/);
  const bodyMatch = html.match(/<body>([\s\S]*?)<script>/);
  if (!bodyMatch) {
    throw new Error('Could not find <body> markup in docs/drop.html');
  }

  document.head.innerHTML = styleMatch ? `<style>${styleMatch[1]}</style>` : '';
  document.body.innerHTML = bodyMatch[1];

  const createdBlobs: Array<{ blob: Blob; url: string }> = [];
  let urlCounter = 0;
  const origCreateObjectURL = URL.createObjectURL;
  const origRevokeObjectURL = URL.revokeObjectURL;

  URL.createObjectURL = vi.fn((blob: Blob) => {
    urlCounter += 1;
    const url = `blob:void-test/${urlCounter}`;
    createdBlobs.push({ blob, url });
    return url;
  });
  URL.revokeObjectURL = vi.fn();

  const fn = new Function(
    `${scriptMatch[1]}\nreturn { renderFileDownload, renderAgeDownload, renderGpgDownload, renderTextNote, renderLoadingShell, showError, resolvePreviewInfo, parseEnvelopeHeader };`
  );
  const api = fn();

  const cleanup = () => {
    URL.createObjectURL = origCreateObjectURL;
    URL.revokeObjectURL = origRevokeObjectURL;
  };

  return { api, createdBlobs, cleanup };
}

function bufferFromBytes(bytes: number[]): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

function bufferFromString(text: string): ArrayBuffer {
  return new TextEncoder().encode(text).buffer;
}

describe('docs/drop.html inline media & PDF preview', () => {
  let ctx: ReturnType<typeof loadDropPage>;

  beforeEach(() => {
    window.location.hash = '';
    ctx = loadDropPage();
  });

  afterEach(() => {
    ctx.cleanup();
    document.body.innerHTML = '';
    document.head.innerHTML = '';
  });

  it('preserves mimeType in parseEnvelopeHeader for v3 and legacy v2 headers', () => {
    const parsedV3 = ctx.api.parseEnvelopeHeader({
      type: 'header',
      envelopeVersion: 3,
      name: 'photo.png',
      size: 123,
      isFile: true,
      mimeType: 'image/png',
      totalEncryptedBytes: 200,
      sha256: 'abc',
    });
    expect(parsedV3.header.mimeType).toBe('image/png');

    const parsedV2 = ctx.api.parseEnvelopeHeader({
      type: 'header',
      name: 'doc.pdf',
      size: 456,
      isFile: true,
      mimeType: 'application/pdf',
      totalEncryptedBytes: 500,
      sha256: 'def',
    });
    expect(parsedV2.header.mimeType).toBe('application/pdf');
  });

  it('renders PNG image inline with wide layout, lightbox, Open in New Tab, and Download button', () => {
    const pngBuf = bufferFromBytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    ctx.api.renderFileDownload(
      pngBuf,
      { name: 'photo.png', size: pngBuf.byteLength, mimeType: 'image/png' },
      { status: 'unsigned', algorithm: 'none' }
    );

    const container = document.getElementById('drop-container')!;
    expect(container.classList.contains('wide')).toBe(true);

    const img = document.querySelector('img.preview-image') as HTMLImageElement;
    expect(img).toBeTruthy();
    expect(img.src).toContain('blob:void-test/');

    const downloadBtn = document.querySelector('a.btn-primary') as HTMLAnchorElement;
    expect(downloadBtn.textContent).toBe('Download File');
    expect(downloadBtn.download).toBe('photo.png');

    const openBtn = document.querySelector('a.btn-secondary') as HTMLAnchorElement;
    expect(openBtn.textContent).toBe('Open in New Tab');
    expect(openBtn.target).toBe('_blank');

    // Lightbox open & close via Escape
    img.click();
    expect(document.querySelector('.lightbox-overlay')).toBeTruthy();
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(document.querySelector('.lightbox-overlay')).toBeNull();
  });

  it('renders SVG safely inside <img> only, omits Open in New Tab, and downloads as octet-stream', () => {
    const svgBuf = bufferFromString('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
    ctx.api.renderFileDownload(
      svgBuf,
      { name: 'icon.svg', size: svgBuf.byteLength, mimeType: 'image/svg+xml' },
      { status: 'unsigned', algorithm: 'none' }
    );

    expect(document.querySelector('img.preview-image')).toBeTruthy();
    expect(document.querySelector('iframe')).toBeNull();
    expect(document.querySelector('object')).toBeNull();
    expect(document.querySelector('a.btn-secondary')).toBeNull();

    const downloadBtn = document.querySelector('a.btn-primary') as HTMLAnchorElement;
    expect(downloadBtn).toBeTruthy();
    const downloadBlob = ctx.createdBlobs.find((b) => b.url === downloadBtn.href);
    expect(downloadBlob?.blob.type).toBe('application/octet-stream');
  });

  it('renders MP4 video inline with wide layout and download controls', () => {
    const mp4Buf = bufferFromBytes([0x00, 0x00, 0x00, 0x18, 0x66, 0x74, 0x79, 0x70, 0x69, 0x73, 0x6f, 0x6d, 0x00, 0x00, 0x00, 0x00]);
    ctx.api.renderFileDownload(
      mp4Buf,
      { name: 'clip.mp4', size: mp4Buf.byteLength },
      { status: 'unsigned', algorithm: 'none' }
    );

    expect(document.getElementById('drop-container')!.classList.contains('wide')).toBe(true);
    const video = document.querySelector('video.preview-video') as HTMLVideoElement;
    expect(video).toBeTruthy();
    expect(video.controls).toBe(true);
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download File');
  });

  it('renders MP3 audio inline with compact layout and download controls', () => {
    const mp3Buf = bufferFromString('ID3\x04\x00\x00\x00\x00');
    ctx.api.renderFileDownload(
      mp3Buf,
      { name: 'song.mp3', size: mp3Buf.byteLength },
      { status: 'unsigned', algorithm: 'none' }
    );

    expect(document.getElementById('drop-container')!.classList.contains('wide')).toBe(false);
    const audio = document.querySelector('audio.preview-audio') as HTMLAudioElement;
    expect(audio).toBeTruthy();
    expect(audio.controls).toBe(true);
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download File');
  });

  it('renders PDF inline in iframe with wide layout, Open in New Tab, and Download button', () => {
    const pdfBuf = bufferFromString('%PDF-1.7\n1 0 obj');
    ctx.api.renderFileDownload(
      pdfBuf,
      { name: 'doc.pdf', size: pdfBuf.byteLength },
      { status: 'unsigned', algorithm: 'none' }
    );

    expect(document.getElementById('drop-container')!.classList.contains('wide')).toBe(true);
    const iframe = document.querySelector('iframe.preview-pdf') as HTMLIFrameElement;
    expect(iframe).toBeTruthy();
    expect(iframe.title).toBe('doc.pdf');
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download File');
    expect(document.querySelector('a.btn-secondary')?.textContent).toBe('Open in New Tab');
  });

  it('renders Ed25519-verified and OpenPGP-signed images inline with Download button, badge, and signature panel', () => {
    const pngBuf = bufferFromBytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    ctx.api.renderFileDownload(
      pngBuf,
      { name: 'ed-signed.png', size: pngBuf.byteLength },
      {
        status: 'verified',
        algorithm: 'ed25519-ssh',
        message: 'Signature verified.',
        fingerprint: 'SHA256:TESTFP',
        sshsigArmor: '-----BEGIN SSH SIGNATURE-----\nSIG\n-----END SSH SIGNATURE-----',
      }
    );
    expect(document.querySelector('img.preview-image')).toBeTruthy();
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download File');
    expect(document.querySelector('.signature-panel')).toBeTruthy();

    document.getElementById('drop-card')!.innerHTML = '';
    ctx.api.renderFileDownload(
      pngBuf,
      { name: 'gpg-signed.png', size: pngBuf.byteLength },
      {
        status: 'legacy-openpgp',
        algorithm: 'openpgp',
        signature: '-----BEGIN PGP SIGNATURE-----\nSIGDATA\n-----END PGP SIGNATURE-----',
      }
    );
    expect(document.querySelector('img.preview-image')).toBeTruthy();
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download File');
    expect(document.querySelector('.signature-panel')).toBeTruthy();
  });

  it('keeps age and OpenPGP recipient-encrypted payloads download-only with compact layout', () => {
    const ageBuf = bufferFromString('age-encryption.org/v1\n...');
    ctx.api.renderAgeDownload(
      ageBuf,
      { name: 'secret.png', recipientEncryption: { mode: 'age', isPostQuantum: false } },
      { status: 'unsigned', algorithm: 'none' }
    );
    expect(document.getElementById('drop-container')!.classList.contains('wide')).toBe(false);
    expect(document.querySelector('img')).toBeNull();
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download Encrypted .AGE');

    document.getElementById('drop-card')!.innerHTML = '';
    ctx.api.renderGpgDownload(
      '-----BEGIN PGP MESSAGE-----\nSECRET\n-----END PGP MESSAGE-----',
      { name: 'secret.png', isGpgEncrypted: true },
      { status: 'unsigned', algorithm: 'none' }
    );
    expect(document.getElementById('drop-container')!.classList.contains('wide')).toBe(false);
    expect(document.querySelector('img')).toBeNull();
    expect(document.querySelector('iframe')).toBeNull();
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download Encrypted .GPG');
  });

  it('refuses to render HTML or unknown binaries inline and resets wide layout', () => {
    const pngBuf = bufferFromBytes([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    ctx.api.renderFileDownload(
      pngBuf,
      { name: 'first.png', size: pngBuf.byteLength },
      { status: 'unsigned', algorithm: 'none' }
    );
    expect(document.getElementById('drop-container')!.classList.contains('wide')).toBe(true);

    document.getElementById('drop-card')!.innerHTML = '';
    const htmlBuf = bufferFromString('<!doctype html><script>alert(1)</script>');
    ctx.api.renderFileDownload(
      htmlBuf,
      { name: 'evil.html', size: htmlBuf.byteLength, mimeType: 'text/html' },
      { status: 'unsigned', algorithm: 'none' }
    );

    expect(document.getElementById('drop-container')!.classList.contains('wide')).toBe(false);
    expect(document.querySelector('iframe')).toBeNull();
    expect(document.querySelector('img')).toBeNull();
    expect(document.querySelector('.file-details')).toBeTruthy();
    expect(document.querySelector('a.btn-primary')?.textContent).toBe('Download File');
  });
});
