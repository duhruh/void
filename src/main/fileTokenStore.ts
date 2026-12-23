import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

export const DEFAULT_MAX_FILE_TOKEN_SIZE_BYTES = 100 * 1024 * 1024; // 100 MB
export const DEFAULT_FILE_TOKEN_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours (matches max Void Drop lifetime)

export interface FileTokenInfo {
  token: string;
  name: string;
  size: number;
  expiresAt: number;
}

export interface FileTokenStoreOptions {
  maxFileSizeBytes?: number;
  ttlMs?: number;
  now?: () => number;
}

interface StoredFileEntry {
  filePath: string;
  name: string;
  size: number;
  expiresAt: number;
}

/**
 * Main-process-only registry mapping opaque random tokens to user-selected file paths.
 * Raw filesystem paths never leave the main process.
 */
export class FileTokenStore {
  private readonly entries = new Map<string, StoredFileEntry>();
  private readonly maxFileSizeBytes: number;
  private readonly ttlMs: number;
  private readonly now: () => number;

  constructor(options: FileTokenStoreOptions = {}) {
    this.maxFileSizeBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_TOKEN_SIZE_BYTES;
    this.ttlMs = options.ttlMs ?? DEFAULT_FILE_TOKEN_TTL_MS;
    this.now = options.now ?? (() => Date.now());
  }

  /**
   * Register a user-selected regular file and return an opaque token descriptor.
   * Never returns the underlying filesystem path.
   */
  registerFile(filePath: string): FileTokenInfo {
    if (typeof filePath !== 'string' || !filePath.trim()) {
      throw new Error('Invalid file path.');
    }

    const currentTime = this.now();
    this.purgeExpired(currentTime);

    const stats = fs.statSync(filePath);
    if (!stats.isFile()) {
      throw new Error('Selected path must be a regular file.');
    }
    if (stats.size > this.maxFileSizeBytes) {
      throw new Error(
        `Selected file exceeds maximum allowed size (${this.maxFileSizeBytes} bytes).`
      );
    }

    const token = crypto.randomBytes(24).toString('hex');
    const name = path.basename(filePath);
    const size = stats.size;
    const expiresAt = currentTime + this.ttlMs;

    this.entries.set(token, {
      filePath,
      name,
      size,
      expiresAt,
    });

    return { token, name, size, expiresAt };
  }

  /**
   * Read the file associated with an active opaque token into a Buffer (caller must zeroize).
   * Main-process-only helper to avoid unnecessary base64 string copies for streaming uploads.
   */
  readBuffer(token: string, maxBytesOverride?: number): Buffer {
    const entry = this.getValidatedEntry(token, maxBytesOverride);
    const buffer = fs.readFileSync(entry.filePath);
    const limit = maxBytesOverride ?? this.maxFileSizeBytes;
    if (buffer.length > limit) {
      buffer.fill(0);
      throw new Error(`Selected file exceeds maximum allowed size (${limit} bytes).`);
    }
    return buffer;
  }

  /**
   * Resolve the underlying filesystem path for an active opaque token.
   * Main-process-only helper; NEVER forward the returned path directly to the renderer.
   */
  resolvePath(token: string): string {
    return this.getValidatedEntry(token).filePath;
  }

  private getValidatedEntry(token: string, maxBytesOverride?: number): StoredFileEntry {
    if (typeof token !== 'string' || !token) {
      throw new Error('Invalid or expired file token.');
    }

    const currentTime = this.now();
    this.purgeExpired(currentTime);

    const entry = this.entries.get(token);
    if (!entry) {
      throw new Error('Invalid or expired file token.');
    }

    const stats = fs.statSync(entry.filePath);
    if (!stats.isFile()) {
      throw new Error('Referenced path is no longer a regular file.');
    }
    const limit = maxBytesOverride ?? this.maxFileSizeBytes;
    if (stats.size > limit) {
      throw new Error(
        `Selected file exceeds maximum allowed size (${limit} bytes).`
      );
    }
    return entry;
  }

  /**
   * Read the file associated with an active opaque token into base64,
   * re-validating regular-file status and size limits, and zeroizing the buffer afterward.
   */
  readBase64(token: string): string {
    let buffer: Buffer | null = null;
    try {
      buffer = this.readBuffer(token);
      return buffer.toString('base64');
    } finally {
      if (buffer) {
        buffer.fill(0);
      }
    }
  }

  /**
   * Release a single file token from memory.
   */
  release(token: string): void {
    if (typeof token !== 'string' || !token) return;
    this.entries.delete(token);
  }

  /**
   * Remove all expired tokens from memory.
   */
  purgeExpired(now = this.now()): void {
    for (const [token, entry] of this.entries.entries()) {
      if (entry.expiresAt <= now) {
        this.entries.delete(token);
      }
    }
  }

  /**
   * Clear all registered tokens from memory.
   */
  clear(): void {
    this.entries.clear();
  }
}
