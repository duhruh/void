import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import {
  MAX_MICRO_MODEL_SIZE_BYTES,
  getMicroModelById,
  isValidSha256Hex,
  normalizeSha256,
  validateManifestEntry,
  type MicroModelManifestEntry,
} from './modelManifest';

export type MicroModelState =
  | 'not_installed'
  | 'downloading'
  | 'verifying'
  | 'installed'
  | 'corrupt';

export type ModelDownloadErrorCode =
  | 'INVALID_MANIFEST'
  | 'INSECURE_PROTOCOL'
  | 'OVERSIZE'
  | 'SIZE_MISMATCH'
  | 'CHECKSUM_MISMATCH'
  | 'ABORTED'
  | 'NETWORK_ERROR'
  | 'INVALID_PATH'
  | 'DOWNLOAD_IN_PROGRESS';

export class ModelDownloadError extends Error {
  readonly code: ModelDownloadErrorCode;

  constructor(code: ModelDownloadErrorCode, message: string) {
    super(message);
    this.name = 'ModelDownloadError';
    this.code = code;
    Object.setPrototypeOf(this, ModelDownloadError.prototype);
  }
}

export interface MicroModelStatus {
  state: MicroModelState;
  modelId: string;
  name?: string;
  version?: string;
  sizeBytes?: number;
  expectedSizeBytes?: number;
  verifiedSha256?: string;
  filePath?: string;
  downloadedBytes?: number;
  progress?: number;
  error?: string;
}

export interface MicroModelProgressEvent {
  modelId: string;
  state: MicroModelState;
  downloadedBytes: number;
  totalBytes: number;
  progress: number;
  error?: string;
}

export interface DownloadModelOptions {
  onProgress?: (event: MicroModelProgressEvent) => void;
  signal?: AbortSignal;
}

export interface ModelDownloaderOptions {
  modelsDir: string;
  fetchFn?: typeof fetch;
}

interface InstalledModelMetadata {
  modelId: string;
  filename: string;
  version: string;
  sizeBytes: number;
  verifiedSha256: string;
  installedAt: string;
}

export function getDefaultModelsDir(appDataDir: string): string {
  return path.join(appDataDir, 'ai-models');
}

function constantTimeHexEqual(a: string, b: string): boolean {
  if (!isValidSha256Hex(a) || !isValidSha256Hex(b)) return false;
  const bufA = Buffer.from(a.toLowerCase(), 'hex');
  const bufB = Buffer.from(b.toLowerCase(), 'hex');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function assertManifestOrThrow(entry: MicroModelManifestEntry): void {
  try {
    validateManifestEntry(entry);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (message.includes('protocol')) {
      throw new ModelDownloadError('INSECURE_PROTOCOL', message);
    }
    if (message.includes('sizeBytes')) {
      throw new ModelDownloadError('OVERSIZE', message);
    }
    throw new ModelDownloadError('INVALID_MANIFEST', message);
  }
}

function createAbortError(message = 'Model operation was aborted.'): ModelDownloadError {
  return new ModelDownloadError('ABORTED', message);
}

async function safeUnlink(filePath: string): Promise<void> {
  try {
    await fs.promises.unlink(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
      // Best-effort cleanup; ignore secondary unlink errors
    }
  }
}

async function atomicRename(tmpPath: string, targetPath: string): Promise<void> {
  await fs.promises.rename(tmpPath, targetPath);
}

/**
 * Manages on-demand HTTPS downloads, local air-gapped imports, pinned SHA-256
 * integrity verification, tamper detection, and removal of < 100 MB ONNX bundles.
 */
export class ModelDownloader {
  private readonly modelsDir: string;
  private readonly fetchFn: typeof fetch;
  private readonly activeStates = new Map<string, MicroModelStatus>();
  private readonly corruptReasons = new Map<string, string>();

  constructor(options: ModelDownloaderOptions) {
    if (!options?.modelsDir || typeof options.modelsDir !== 'string') {
      throw new ModelDownloadError('INVALID_PATH', 'modelsDir must be a non-empty path.');
    }
    this.modelsDir = path.resolve(options.modelsDir);
    this.fetchFn = options.fetchFn ?? globalThis.fetch;
  }

  getModelsDir(): string {
    return this.modelsDir;
  }

  private resolveInsideModelsDir(filename: string): string {
    const resolved = path.resolve(this.modelsDir, filename);
    const relative = path.relative(this.modelsDir, resolved);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
      throw new ModelDownloadError('INVALID_PATH', `Unsafe path outside modelsDir: ${filename}`);
    }
    return resolved;
  }

  private getMetaPath(modelId: string): string {
    if (!modelId || !/^[a-zA-Z0-9._-]+$/.test(modelId)) {
      throw new ModelDownloadError('INVALID_PATH', `Invalid modelId: ${String(modelId)}`);
    }
    return this.resolveInsideModelsDir(`${modelId}.meta.json`);
  }

  private getBundlePath(entry: MicroModelManifestEntry): string {
    return this.resolveInsideModelsDir(entry.filename);
  }

  private makeTempPath(filename: string): string {
    const token = crypto.randomBytes(6).toString('hex');
    return this.resolveInsideModelsDir(`${filename}.${token}.tmp`);
  }

  private async ensureModelsDir(): Promise<void> {
    await fs.promises.mkdir(this.modelsDir, { recursive: true });
  }

  private async readMetadata(modelId: string): Promise<InstalledModelMetadata | null> {
    const metaPath = this.getMetaPath(modelId);
    try {
      const raw = await fs.promises.readFile(metaPath, 'utf-8');
      const parsed = JSON.parse(raw) as Partial<InstalledModelMetadata>;
      if (
        parsed.modelId !== modelId ||
        typeof parsed.filename !== 'string' ||
        typeof parsed.version !== 'string' ||
        typeof parsed.sizeBytes !== 'number' ||
        !isValidSha256Hex(parsed.verifiedSha256)
      ) {
        return null;
      }
      return {
        modelId: parsed.modelId,
        filename: parsed.filename,
        version: parsed.version,
        sizeBytes: parsed.sizeBytes,
        verifiedSha256: parsed.verifiedSha256.toLowerCase(),
        installedAt: typeof parsed.installedAt === 'string' ? parsed.installedAt : '',
      };
    } catch {
      return null;
    }
  }

  private async writeMetadata(meta: InstalledModelMetadata): Promise<void> {
    const metaPath = this.getMetaPath(meta.modelId);
    const metaTmp = this.makeTempPath(`${meta.modelId}.meta.json`);
    try {
      await fs.promises.writeFile(metaTmp, JSON.stringify(meta, null, 2), 'utf-8');
      await atomicRename(metaTmp, metaPath);
    } catch (err) {
      await safeUnlink(metaTmp);
      throw err;
    }
  }

  async getStatus(modelId: string, manifestEntry?: MicroModelManifestEntry): Promise<MicroModelStatus> {
    const active = this.activeStates.get(modelId);
    if (active) {
      return { ...active };
    }

    const entry = manifestEntry ?? getMicroModelById(modelId);
    const meta = await this.readMetadata(modelId);
    const corruptReason = this.corruptReasons.get(modelId);

    const filename = entry?.filename ?? meta?.filename;
    if (!filename) {
      return {
        state: corruptReason ? 'corrupt' : 'not_installed',
        modelId,
        ...(entry ? { name: entry.name, version: entry.version, expectedSizeBytes: entry.sizeBytes } : {}),
        ...(corruptReason ? { error: corruptReason } : {}),
      };
    }

    const bundlePath = this.resolveInsideModelsDir(filename);
    let stat: fs.Stats | null = null;
    try {
      stat = await fs.promises.stat(bundlePath);
    } catch {
      stat = null;
    }

    if (!stat || !stat.isFile()) {
      return {
        state: 'not_installed',
        modelId,
        ...(entry ? { name: entry.name, version: entry.version, expectedSizeBytes: entry.sizeBytes } : {}),
      };
    }

    if (corruptReason) {
      return {
        state: 'corrupt',
        modelId,
        ...(entry ? { name: entry.name, version: entry.version, expectedSizeBytes: entry.sizeBytes } : {}),
        sizeBytes: stat.size,
        filePath: bundlePath,
        error: corruptReason,
      };
    }

    if (!meta) {
      return {
        state: 'corrupt',
        modelId,
        ...(entry ? { name: entry.name, version: entry.version, expectedSizeBytes: entry.sizeBytes } : {}),
        sizeBytes: stat.size,
        filePath: bundlePath,
        error: 'Missing verification metadata for installed bundle.',
      };
    }

    if (stat.size !== meta.sizeBytes || (entry && stat.size !== entry.sizeBytes)) {
      return {
        state: 'corrupt',
        modelId,
        ...(entry ? { name: entry.name, version: entry.version, expectedSizeBytes: entry.sizeBytes } : {}),
        sizeBytes: stat.size,
        filePath: bundlePath,
        error: 'Installed bundle size does not match pinned manifest.',
      };
    }

    if (entry && !constantTimeHexEqual(meta.verifiedSha256, entry.sha256)) {
      return {
        state: 'corrupt',
        modelId,
        name: entry.name,
        version: entry.version,
        expectedSizeBytes: entry.sizeBytes,
        sizeBytes: stat.size,
        filePath: bundlePath,
        error: 'Installed bundle SHA-256 metadata does not match pinned manifest.',
      };
    }

    return {
      state: 'installed',
      modelId,
      ...(entry ? { name: entry.name, expectedSizeBytes: entry.sizeBytes } : {}),
      version: meta.version,
      sizeBytes: stat.size,
      verifiedSha256: meta.verifiedSha256,
      filePath: bundlePath,
      downloadedBytes: stat.size,
      progress: 1,
    };
  }

  private emitState(
    entry: MicroModelManifestEntry,
    state: MicroModelState,
    downloadedBytes: number,
    onProgress?: (event: MicroModelProgressEvent) => void,
    error?: string
  ): void {
    const progress =
      entry.sizeBytes > 0 ? Math.min(1, Math.max(0, downloadedBytes / entry.sizeBytes)) : 0;

    if (state === 'downloading' || state === 'verifying') {
      this.activeStates.set(entry.id, {
        state,
        modelId: entry.id,
        name: entry.name,
        version: entry.version,
        expectedSizeBytes: entry.sizeBytes,
        downloadedBytes,
        progress,
        ...(error ? { error } : {}),
      });
    } else {
      this.activeStates.delete(entry.id);
    }

    onProgress?.({
      modelId: entry.id,
      state,
      downloadedBytes,
      totalBytes: entry.sizeBytes,
      progress,
      ...(error ? { error } : {}),
    });
  }

  /**
   * Downloads a model bundle over HTTPS only into a temporary file, enforces exact
   * byte limits (< 100 MB), verifies pinned SHA-256 digest, and atomically moves
   * into place only on match. Deletes the temp file immediately on any failure.
   */
  async downloadModel(
    entry: MicroModelManifestEntry,
    options: DownloadModelOptions = {}
  ): Promise<MicroModelStatus> {
    assertManifestOrThrow(entry);

    if (this.activeStates.has(entry.id)) {
      throw new ModelDownloadError(
        'DOWNLOAD_IN_PROGRESS',
        `Download already in progress for model "${entry.id}".`
      );
    }

    const { onProgress, signal } = options;
    if (signal?.aborted) {
      throw createAbortError();
    }

    if (typeof this.fetchFn !== 'function') {
      throw new ModelDownloadError('NETWORK_ERROR', 'No fetch implementation available.');
    }

    const expectedSha256 = normalizeSha256(entry.sha256);
    const parsedUrl = new URL(entry.downloadUrl);
    if (parsedUrl.protocol !== 'https:') {
      throw new ModelDownloadError(
        'INSECURE_PROTOCOL',
        `Refusing non-HTTPS download URL protocol "${parsedUrl.protocol}".`
      );
    }

    await this.ensureModelsDir();
    const tmpPath = this.makeTempPath(entry.filename);
    const finalPath = this.getBundlePath(entry);
    let fileHandle: fs.promises.FileHandle | null = null;
    let downloadedBytes = 0;

    this.corruptReasons.delete(entry.id);
    this.emitState(entry, 'downloading', 0, onProgress);

    try {
      let response: Response;
      try {
        response = await this.fetchFn(entry.downloadUrl, {
          method: 'GET',
          redirect: 'follow',
          signal,
        });
      } catch (err) {
        if (signal?.aborted || (err as Error)?.name === 'AbortError') {
          throw createAbortError();
        }
        throw new ModelDownloadError(
          'NETWORK_ERROR',
          `Network error downloading "${entry.id}": ${err instanceof Error ? err.message : String(err)}`
        );
      }

      if (response.url) {
        let finalUrl: URL;
        try {
          finalUrl = new URL(response.url);
        } catch {
          throw new ModelDownloadError('INSECURE_PROTOCOL', 'Invalid final response URL.');
        }
        if (finalUrl.protocol !== 'https:') {
          throw new ModelDownloadError(
            'INSECURE_PROTOCOL',
            `Refusing redirected non-HTTPS URL protocol "${finalUrl.protocol}".`
          );
        }
      }

      if (!response.ok) {
        throw new ModelDownloadError(
          'NETWORK_ERROR',
          `HTTP ${response.status} downloading "${entry.id}".`
        );
      }

      const contentLengthHeader = response.headers?.get?.('content-length');
      if (contentLengthHeader) {
        const declaredLength = Number(contentLengthHeader);
        if (
          Number.isFinite(declaredLength) &&
          (declaredLength >= MAX_MICRO_MODEL_SIZE_BYTES || declaredLength > entry.sizeBytes)
        ) {
          throw new ModelDownloadError(
            'OVERSIZE',
            `Remote Content-Length (${declaredLength}) exceeds allowed size (${entry.sizeBytes} bytes).`
          );
        }
      }

      const hash = crypto.createHash('sha256');
      fileHandle = await fs.promises.open(tmpPath, 'w', 0o600);

      if (response.body && typeof response.body.getReader === 'function') {
        const reader = response.body.getReader();
        try {
          while (true) {
            if (signal?.aborted) {
              await reader.cancel().catch(() => {});
              throw createAbortError();
            }
            const { done, value } = await reader.read();
            if (done) break;
            if (!value || value.byteLength === 0) continue;

            downloadedBytes += value.byteLength;
            if (downloadedBytes >= MAX_MICRO_MODEL_SIZE_BYTES || downloadedBytes > entry.sizeBytes) {
              await reader.cancel().catch(() => {});
              throw new ModelDownloadError(
                'OVERSIZE',
                `Downloaded stream exceeded expected size limit of ${entry.sizeBytes} bytes.`
              );
            }

            hash.update(value);
            await fileHandle.write(value);
            this.emitState(entry, 'downloading', downloadedBytes, onProgress);
          }
        } finally {
          reader.releaseLock?.();
        }
      } else {
        const arrayBuf = await response.arrayBuffer();
        if (signal?.aborted) {
          throw createAbortError();
        }
        const buf = Buffer.from(arrayBuf);
        downloadedBytes = buf.byteLength;
        if (downloadedBytes >= MAX_MICRO_MODEL_SIZE_BYTES || downloadedBytes > entry.sizeBytes) {
          throw new ModelDownloadError(
            'OVERSIZE',
            `Downloaded payload (${downloadedBytes} bytes) exceeded expected size limit (${entry.sizeBytes} bytes).`
          );
        }
        hash.update(buf);
        await fileHandle.write(buf);
        this.emitState(entry, 'downloading', downloadedBytes, onProgress);
      }

      await fileHandle.close();
      fileHandle = null;

      if (signal?.aborted) {
        throw createAbortError();
      }

      this.emitState(entry, 'verifying', downloadedBytes, onProgress);

      if (downloadedBytes !== entry.sizeBytes) {
        throw new ModelDownloadError(
          'SIZE_MISMATCH',
          `Downloaded size mismatch: expected ${entry.sizeBytes} bytes, got ${downloadedBytes} bytes.`
        );
      }

      const actualSha256 = hash.digest('hex').toLowerCase();
      if (!constantTimeHexEqual(actualSha256, expectedSha256)) {
        throw new ModelDownloadError(
          'CHECKSUM_MISMATCH',
          `SHA-256 verification failed for "${entry.id}". Temp file removed.`
        );
      }

      if (signal?.aborted) {
        throw createAbortError();
      }

      await atomicRename(tmpPath, finalPath);
      await this.writeMetadata({
        modelId: entry.id,
        filename: entry.filename,
        version: entry.version,
        sizeBytes: downloadedBytes,
        verifiedSha256: actualSha256,
        installedAt: new Date().toISOString(),
      });

      this.activeStates.delete(entry.id);
      this.emitState(entry, 'installed', downloadedBytes, onProgress);

      return {
        state: 'installed',
        modelId: entry.id,
        name: entry.name,
        version: entry.version,
        sizeBytes: downloadedBytes,
        expectedSizeBytes: entry.sizeBytes,
        verifiedSha256: actualSha256,
        filePath: finalPath,
        downloadedBytes,
        progress: 1,
      };
    } catch (err) {
      if (fileHandle) {
        await fileHandle.close().catch(() => {});
        fileHandle = null;
      }
      await safeUnlink(tmpPath);
      this.activeStates.delete(entry.id);
      if (signal?.aborted && !(err instanceof ModelDownloadError && err.code === 'ABORTED')) {
        throw createAbortError();
      }
      throw err;
    }
  }

  /**
   * Imports a user-supplied local model bundle (for offline/air-gapped installs).
   * Copies to a temp file, enforces exact size and pinned SHA-256 match, and
   * atomically commits only on success.
   */
  async importLocalBundle(
    localPath: string,
    entry: MicroModelManifestEntry,
    options: DownloadModelOptions = {}
  ): Promise<MicroModelStatus> {
    assertManifestOrThrow(entry);
    if (!localPath || typeof localPath !== 'string' || localPath.includes('\0')) {
      throw new ModelDownloadError('INVALID_PATH', 'Local bundle path must be a non-empty string.');
    }

    const { onProgress, signal } = options;
    if (signal?.aborted) {
      throw createAbortError();
    }

    if (this.activeStates.has(entry.id)) {
      throw new ModelDownloadError(
        'DOWNLOAD_IN_PROGRESS',
        `An operation is already in progress for model "${entry.id}".`
      );
    }

    const resolvedSource = path.resolve(localPath);
    let sourceStat: fs.Stats;
    try {
      sourceStat = await fs.promises.stat(resolvedSource);
    } catch {
      throw new ModelDownloadError('INVALID_PATH', `Local bundle not found: ${resolvedSource}`);
    }
    if (!sourceStat.isFile()) {
      throw new ModelDownloadError('INVALID_PATH', 'Local bundle path must refer to a file.');
    }
    if (sourceStat.size >= MAX_MICRO_MODEL_SIZE_BYTES) {
      throw new ModelDownloadError(
        'OVERSIZE',
        `Local bundle size (${sourceStat.size}) exceeds the 100 MB limit.`
      );
    }
    if (sourceStat.size !== entry.sizeBytes) {
      throw new ModelDownloadError(
        'SIZE_MISMATCH',
        `Local bundle size mismatch: expected ${entry.sizeBytes} bytes, got ${sourceStat.size} bytes.`
      );
    }

    await this.ensureModelsDir();
    const tmpPath = this.makeTempPath(entry.filename);
    const finalPath = this.getBundlePath(entry);
    const expectedSha256 = normalizeSha256(entry.sha256);

    this.corruptReasons.delete(entry.id);
    this.emitState(entry, 'verifying', 0, onProgress);

    let readStream: fs.ReadStream | null = null;
    let fileHandle: fs.promises.FileHandle | null = null;
    let copiedBytes = 0;

    try {
      const hash = crypto.createHash('sha256');
      fileHandle = await fs.promises.open(tmpPath, 'w', 0o600);
      readStream = fs.createReadStream(resolvedSource);

      for await (const chunk of readStream) {
        if (signal?.aborted) {
          throw createAbortError();
        }
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        copiedBytes += buf.byteLength;
        if (copiedBytes >= MAX_MICRO_MODEL_SIZE_BYTES || copiedBytes > entry.sizeBytes) {
          throw new ModelDownloadError(
            'OVERSIZE',
            `Local bundle exceeded expected size limit of ${entry.sizeBytes} bytes.`
          );
        }
        hash.update(buf);
        await fileHandle.write(buf);
        this.emitState(entry, 'verifying', copiedBytes, onProgress);
      }

      await fileHandle.close();
      fileHandle = null;

      if (copiedBytes !== entry.sizeBytes) {
        throw new ModelDownloadError(
          'SIZE_MISMATCH',
          `Local bundle size mismatch: expected ${entry.sizeBytes} bytes, got ${copiedBytes} bytes.`
        );
      }

      const actualSha256 = hash.digest('hex').toLowerCase();
      if (!constantTimeHexEqual(actualSha256, expectedSha256)) {
        throw new ModelDownloadError(
          'CHECKSUM_MISMATCH',
          `Local bundle SHA-256 verification failed for "${entry.id}".`
        );
      }

      await atomicRename(tmpPath, finalPath);
      await this.writeMetadata({
        modelId: entry.id,
        filename: entry.filename,
        version: entry.version,
        sizeBytes: copiedBytes,
        verifiedSha256: actualSha256,
        installedAt: new Date().toISOString(),
      });

      this.activeStates.delete(entry.id);
      this.emitState(entry, 'installed', copiedBytes, onProgress);

      return {
        state: 'installed',
        modelId: entry.id,
        name: entry.name,
        version: entry.version,
        sizeBytes: copiedBytes,
        expectedSizeBytes: entry.sizeBytes,
        verifiedSha256: actualSha256,
        filePath: finalPath,
        downloadedBytes: copiedBytes,
        progress: 1,
      };
    } catch (err) {
      readStream?.destroy();
      if (fileHandle) {
        await fileHandle.close().catch(() => {});
        fileHandle = null;
      }
      await safeUnlink(tmpPath);
      this.activeStates.delete(entry.id);
      throw err;
    }
  }

  /**
   * Re-hashes the installed bundle on disk to detect tampering or corruption.
   * Marks the model status as 'corrupt' and returns false on any mismatch.
   */
  async verifyInstalledModel(entry: MicroModelManifestEntry): Promise<boolean> {
    try {
      validateManifestEntry(entry);
    } catch {
      return false;
    }

    const bundlePath = this.getBundlePath(entry);
    const meta = await this.readMetadata(entry.id);
    if (!meta || meta.filename !== entry.filename) {
      try {
        const stat = await fs.promises.stat(bundlePath);
        if (stat.isFile()) {
          this.corruptReasons.set(entry.id, 'Missing or invalid verification metadata.');
        }
      } catch {
        this.corruptReasons.delete(entry.id);
      }
      return false;
    }

    let stat: fs.Stats;
    try {
      stat = await fs.promises.stat(bundlePath);
    } catch {
      this.corruptReasons.delete(entry.id);
      return false;
    }

    if (!stat.isFile()) {
      this.corruptReasons.set(entry.id, 'Installed bundle path is not a regular file.');
      return false;
    }

    if (stat.size !== entry.sizeBytes || stat.size >= MAX_MICRO_MODEL_SIZE_BYTES) {
      this.corruptReasons.set(
        entry.id,
        `Bundle size mismatch on disk (expected ${entry.sizeBytes}, found ${stat.size}).`
      );
      return false;
    }

    if (!constantTimeHexEqual(meta.verifiedSha256, entry.sha256)) {
      this.corruptReasons.set(entry.id, 'Stored verification metadata does not match pinned SHA-256.');
      return false;
    }

    const hash = crypto.createHash('sha256');
    let totalBytes = 0;
    const stream = fs.createReadStream(bundlePath);
    try {
      for await (const chunk of stream) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.byteLength;
        if (totalBytes > entry.sizeBytes || totalBytes >= MAX_MICRO_MODEL_SIZE_BYTES) {
          stream.destroy();
          this.corruptReasons.set(entry.id, 'Bundle on disk exceeded expected size.');
          return false;
        }
        hash.update(buf);
      }
    } catch {
      stream.destroy();
      this.corruptReasons.set(entry.id, 'Failed to read installed bundle for verification.');
      return false;
    }

    const actualSha256 = hash.digest('hex').toLowerCase();
    if (totalBytes !== entry.sizeBytes || !constantTimeHexEqual(actualSha256, entry.sha256)) {
      this.corruptReasons.set(entry.id, 'SHA-256 integrity verification failed — file may be tampered.');
      return false;
    }

    this.corruptReasons.delete(entry.id);
    return true;
  }

  /**
   * Resolves the bundle path ONLY when it exists and passes full SHA-256 verification.
   */
  async getVerifiedBundlePath(entry: MicroModelManifestEntry): Promise<string | null> {
    const valid = await this.verifyInstalledModel(entry);
    if (!valid) return null;
    return this.getBundlePath(entry);
  }

  /**
   * Removes the installed bundle, verification metadata, and any lingering .tmp files.
   */
  async removeModel(modelId: string, manifestEntry?: MicroModelManifestEntry): Promise<boolean> {
    const entry = manifestEntry ?? getMicroModelById(modelId);
    const meta = await this.readMetadata(modelId);
    const filename = entry?.filename ?? meta?.filename;

    let removed = false;
    this.activeStates.delete(modelId);
    this.corruptReasons.delete(modelId);

    const unlinkTrack = async (target: string) => {
      try {
        await fs.promises.unlink(target);
        removed = true;
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
          throw err;
        }
      }
    };

    if (filename) {
      await unlinkTrack(this.resolveInsideModelsDir(filename));
    }
    await unlinkTrack(this.getMetaPath(modelId));

    // Clean up any stale temp files for this bundle or metadata
    try {
      const entries = await fs.promises.readdir(this.modelsDir);
      const prefixes = [
        ...(filename ? [`${filename}.`] : []),
        `${modelId}.meta.json.`,
      ];
      for (const name of entries) {
        if (name.endsWith('.tmp') && prefixes.some((p) => name.startsWith(p))) {
          await unlinkTrack(this.resolveInsideModelsDir(name));
        }
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') {
        throw err;
      }
    }

    return removed;
  }
}
