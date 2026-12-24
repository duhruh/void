import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  MAX_MICRO_MODEL_SIZE_BYTES,
  ModelDownloadError,
  ModelDownloader,
  getDefaultMicroModel,
  getMicroModelById,
  isValidSha256Hex,
  type MicroModelManifestEntry,
  type MicroModelProgressEvent,
} from './index';

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function makeStreamingResponse(
  payload: Buffer,
  options: {
    status?: number;
    chunkSize?: number;
    headers?: Record<string, string>;
    url?: string;
    onChunk?: (index: number) => void;
  } = {}
): Response {
  const { status = 200, chunkSize = 16, headers = {}, url, onChunk } = options;
  let offset = 0;
  let idx = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= payload.length) {
        controller.close();
        return;
      }
      const end = Math.min(offset + chunkSize, payload.length);
      onChunk?.(idx++);
      controller.enqueue(new Uint8Array(payload.subarray(offset, end)));
      offset = end;
    },
  });
  const res = new Response(body, { status, headers });
  if (url) {
    Object.defineProperty(res, 'url', { value: url, configurable: true });
  }
  return res;
}

describe('modelManifest', () => {
  it('exposes a pinned <100 MB default manifest entry with valid SHA-256 and HTTPS URL', () => {
    const def = getDefaultMicroModel();
    expect(def.sizeBytes).toBeGreaterThan(0);
    expect(def.sizeBytes).toBeLessThan(MAX_MICRO_MODEL_SIZE_BYTES);
    expect(def.downloadUrl.startsWith('https://github.com/duhruh/void/releases/download/')).toBe(true);
    expect(isValidSha256Hex(def.sha256)).toBe(true);
    expect(def.capabilities).toEqual(['embed', 'classify_secret', 'summarize_intent']);
    expect(getMicroModelById(def.id)).toEqual(def);
    expect(getMicroModelById('does-not-exist')).toBeUndefined();
  });
});

describe('ModelDownloader', () => {
  let tmpDir: string;
  let modelsDir: string;
  const payload = Buffer.from('void-micro-onnx-test-payload-'.repeat(4));
  const payloadHash = sha256Hex(payload);

  const makeEntry = (overrides: Partial<MicroModelManifestEntry> = {}): MicroModelManifestEntry => ({
    id: 'test-micro-v1',
    name: 'Test Micro ONNX',
    filename: 'test-micro-v1.onnx',
    version: '1.0.0',
    sizeBytes: payload.byteLength,
    downloadUrl: 'https://github.com/duhruh/void/releases/download/micro-test/test-micro-v1.onnx',
    sha256: payloadHash,
    capabilities: ['embed', 'classify_secret', 'summarize_intent'],
    ...overrides,
  });

  async function listTmpFiles(): Promise<string[]> {
    try {
      const files = await fs.promises.readdir(modelsDir);
      return files.filter((f) => f.endsWith('.tmp'));
    } catch {
      return [];
    }
  }

  beforeEach(async () => {
    tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'void-model-dl-'));
    modelsDir = path.join(tmpDir, 'ai-models');
  });

  afterEach(async () => {
    await fs.promises.rm(tmpDir, { recursive: true, force: true });
  });

  it('downloads over HTTPS, verifies SHA-256, emits progress, and atomically installs', async () => {
    const entry = makeEntry();
    const fetchFn = vi.fn(async () =>
      makeStreamingResponse(payload, {
        headers: { 'content-length': String(payload.byteLength) },
        url: entry.downloadUrl,
      })
    );
    const downloader = new ModelDownloader({ modelsDir, fetchFn: fetchFn as unknown as typeof fetch });

    expect((await downloader.getStatus(entry.id, entry)).state).toBe('not_installed');

    const events: MicroModelProgressEvent[] = [];
    const status = await downloader.downloadModel(entry, {
      onProgress: (e) => events.push(e),
    });

    expect(status.state).toBe('installed');
    expect(status.verifiedSha256).toBe(payloadHash);
    expect(status.sizeBytes).toBe(payload.byteLength);
    expect(events.some((e) => e.state === 'downloading')).toBe(true);
    expect(events.some((e) => e.state === 'verifying')).toBe(true);
    expect(events[events.length - 1].state).toBe('installed');
    expect(await listTmpFiles()).toEqual([]);

    const persisted = await fs.promises.readFile(path.join(modelsDir, entry.filename));
    expect(persisted.equals(payload)).toBe(true);
    expect(await downloader.verifyInstalledModel(entry)).toBe(true);
    expect((await downloader.getStatus(entry.id, entry)).state).toBe('installed');
  });

  it('rejects tampered SHA-256 checksum and immediately deletes .tmp file', async () => {
    const entry = makeEntry({ sha256: 'a'.repeat(64) });
    const fetchFn = vi.fn(async () => makeStreamingResponse(payload));
    const downloader = new ModelDownloader({ modelsDir, fetchFn: fetchFn as unknown as typeof fetch });

    await expect(downloader.downloadModel(entry)).rejects.toMatchObject({
      code: 'CHECKSUM_MISMATCH',
    });
    expect(await listTmpFiles()).toEqual([]);
    expect((await downloader.getStatus(entry.id, entry)).state).toBe('not_installed');
  });

  it('rejects non-HTTPS download URLs and HTTPS-to-HTTP redirects', async () => {
    const fetchFn = vi.fn(async () => makeStreamingResponse(payload));
    const downloader = new ModelDownloader({ modelsDir, fetchFn: fetchFn as unknown as typeof fetch });

    const httpEntry = makeEntry({
      downloadUrl: 'http://github.com/duhruh/void/releases/download/v1/model.onnx',
    });
    await expect(downloader.downloadModel(httpEntry)).rejects.toMatchObject({
      code: 'INSECURE_PROTOCOL',
    });
    expect(fetchFn).not.toHaveBeenCalled();

    const redirectDownloader = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () =>
        makeStreamingResponse(payload, { url: 'http://insecure.example.com/model.onnx' })
      ) as unknown as typeof fetch,
    });
    await expect(redirectDownloader.downloadModel(makeEntry())).rejects.toMatchObject({
      code: 'INSECURE_PROTOCOL',
    });
    expect(await listTmpFiles()).toEqual([]);
  });

  it('rejects oversize manifests, oversize Content-Length, and oversize streamed payloads', async () => {
    const fetchFn = vi.fn(async () => makeStreamingResponse(payload));
    const downloader = new ModelDownloader({ modelsDir, fetchFn: fetchFn as unknown as typeof fetch });

    // Manifest >= 100 MB
    await expect(
      downloader.downloadModel(makeEntry({ sizeBytes: MAX_MICRO_MODEL_SIZE_BYTES }))
    ).rejects.toMatchObject({ code: 'OVERSIZE' });

    // Content-Length larger than expected
    const headerOversize = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () =>
        makeStreamingResponse(payload, {
          headers: { 'content-length': String(payload.byteLength + 1024) },
        })
      ) as unknown as typeof fetch,
    });
    await expect(headerOversize.downloadModel(makeEntry())).rejects.toMatchObject({
      code: 'OVERSIZE',
    });
    expect(await listTmpFiles()).toEqual([]);

    // Stream emits more bytes than declared
    const extraPayload = Buffer.concat([payload, Buffer.from('extra-bytes')]);
    const streamOversize = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () => makeStreamingResponse(extraPayload)) as unknown as typeof fetch,
    });
    await expect(streamOversize.downloadModel(makeEntry())).rejects.toMatchObject({
      code: 'OVERSIZE',
    });
    expect(await listTmpFiles()).toEqual([]);
  });

  it('rejects undersized payloads and cleans up .tmp files', async () => {
    const shortPayload = payload.subarray(0, payload.byteLength - 5);
    const downloader = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () => makeStreamingResponse(shortPayload)) as unknown as typeof fetch,
    });
    await expect(downloader.downloadModel(makeEntry())).rejects.toMatchObject({
      code: 'SIZE_MISMATCH',
    });
    expect(await listTmpFiles()).toEqual([]);
  });

  it('cancels download on AbortSignal and removes .tmp files', async () => {
    const entry = makeEntry();
    const controller = new AbortController();
    const downloader = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () =>
        makeStreamingResponse(payload, {
          chunkSize: 10,
          onChunk: (idx) => {
            if (idx === 1) controller.abort();
          },
        })
      ) as unknown as typeof fetch,
    });

    await expect(
      downloader.downloadModel(entry, { signal: controller.signal })
    ).rejects.toBeInstanceOf(ModelDownloadError);
    expect(await listTmpFiles()).toEqual([]);
    expect((await downloader.getStatus(entry.id, entry)).state).toBe('not_installed');
  });

  it('cleans up .tmp file on network error', async () => {
    const downloader = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () => {
        throw new Error('ECONNRESET');
      }) as unknown as typeof fetch,
    });
    await expect(downloader.downloadModel(makeEntry())).rejects.toMatchObject({
      code: 'NETWORK_ERROR',
    });
    expect(await listTmpFiles()).toEqual([]);
  });

  it('imports a verified local bundle and rejects tampered or wrong-size local bundles', async () => {
    const entry = makeEntry();
    const downloader = new ModelDownloader({ modelsDir });

    const validSource = path.join(tmpDir, 'valid.onnx');
    await fs.promises.writeFile(validSource, payload);

    const status = await downloader.importLocalBundle(validSource, entry);
    expect(status.state).toBe('installed');
    expect(status.verifiedSha256).toBe(payloadHash);
    expect(await downloader.verifyInstalledModel(entry)).toBe(true);

    // Tampered same-size local bundle
    const tampered = Buffer.from(payload);
    tampered[0] = tampered[0] ^ 0xff;
    const tamperedSource = path.join(tmpDir, 'tampered.onnx');
    await fs.promises.writeFile(tamperedSource, tampered);
    await expect(downloader.importLocalBundle(tamperedSource, entry)).rejects.toMatchObject({
      code: 'CHECKSUM_MISMATCH',
    });

    // Wrong-size local bundle
    const wrongSizeSource = path.join(tmpDir, 'short.onnx');
    await fs.promises.writeFile(wrongSizeSource, payload.subarray(0, 10));
    await expect(downloader.importLocalBundle(wrongSizeSource, entry)).rejects.toMatchObject({
      code: 'SIZE_MISMATCH',
    });
    expect(await listTmpFiles()).toEqual([]);
  });

  it('detects tampering on disk and marks model corrupt', async () => {
    const entry = makeEntry();
    const downloader = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () => makeStreamingResponse(payload)) as unknown as typeof fetch,
    });

    await downloader.downloadModel(entry);
    expect(await downloader.verifyInstalledModel(entry)).toBe(true);

    const installedPath = path.join(modelsDir, entry.filename);
    const corrupted = Buffer.from(payload);
    corrupted[corrupted.length - 1] ^= 0x01;
    await fs.promises.writeFile(installedPath, corrupted);

    expect(await downloader.verifyInstalledModel(entry)).toBe(false);
    expect(await downloader.getVerifiedBundlePath(entry)).toBeNull();
    expect((await downloader.getStatus(entry.id, entry)).state).toBe('corrupt');
  });

  it('removes installed bundle, metadata, and stale .tmp files cleanly', async () => {
    const entry = makeEntry();
    const downloader = new ModelDownloader({
      modelsDir,
      fetchFn: vi.fn(async () => makeStreamingResponse(payload)) as unknown as typeof fetch,
    });

    await downloader.downloadModel(entry);
    const staleTmp = path.join(modelsDir, `${entry.filename}.stale123.tmp`);
    await fs.promises.writeFile(staleTmp, 'partial');

    const removed = await downloader.removeModel(entry.id, entry);
    expect(removed).toBe(true);
    expect((await downloader.getStatus(entry.id, entry)).state).toBe('not_installed');
    expect(await listTmpFiles()).toEqual([]);
    expect(await downloader.removeModel(entry.id, entry)).toBe(false);
  });
});
