import * as crypto from 'crypto';
import type { SecretData } from './gopass';

export type SecretField = 'password' | 'username' | 'totp';

export interface ClipboardLike {
  writeText(text: string): void;
  readText(): string;
  clear(): void;
  writeBuffer?(format: string, buffer: Buffer): void;
}

export interface ClipboardWriteOptions {
  isSecret: boolean;
  purgeDelaySeconds?: number;
}

export interface ConcealedFormatEntry {
  format: string;
  buffer: Buffer;
}

export const DEFAULT_CLIPBOARD_PURGE_DELAY_SECONDS = 30;

/**
 * Returns OS-native clipboard exclusion/concealed format markers for sensitive data.
 * Each call creates fresh Buffer instances to prevent accidental cross-call mutation.
 */
export function getConcealedFormats(platform: NodeJS.Platform): ConcealedFormatEntry[] {
  if (platform === 'win32') {
    return [
      { format: 'ExcludeClipboardContentFromMonitorProcessing', buffer: Buffer.from([1, 0, 0, 0]) },
      { format: 'CanIncludeInClipboardHistory', buffer: Buffer.alloc(4, 0) },
      { format: 'CanUploadToCloudClipboard', buffer: Buffer.alloc(4, 0) },
    ];
  }

  if (platform === 'darwin') {
    return [
      { format: 'org.nspasteboard.ConcealedType', buffer: Buffer.alloc(0) },
      { format: 'org.nspasteboard.TransientType', buffer: Buffer.alloc(0) },
    ];
  }

  if (platform === 'linux') {
    return [
      { format: 'x-kde-passwordManagerHint', buffer: Buffer.from('secret', 'utf8') },
    ];
  }

  return [];
}

/**
 * Computes a SHA-256 hex digest of clipboard text so plaintext secrets are never retained in memory.
 */
export function hashClipboardText(text: string): string {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function getMetaCaseInsensitive(metadata: Record<string, string> | undefined, targetKey: string): string {
  if (!metadata) return '';
  const targetLower = targetKey.toLowerCase();
  const foundKey = Object.keys(metadata).find((key) => key.toLowerCase() === targetLower);
  return foundKey ? metadata[foundKey] : '';
}

/**
 * Pure helper that extracts a copyable field from a SecretData payload using case-insensitive lookup.
 */
export function extractSecretField(data: SecretData, field: SecretField): string {
  if (field === 'password') {
    return data.password || '';
  }

  if (field === 'username') {
    return (
      getMetaCaseInsensitive(data.metadata, 'username') ||
      getMetaCaseInsensitive(data.metadata, 'login') ||
      getMetaCaseInsensitive(data.metadata, 'user') ||
      ''
    );
  }

  if (field === 'totp') {
    return (
      getMetaCaseInsensitive(data.metadata, 'totp') ||
      getMetaCaseInsensitive(data.metadata, 'otp') ||
      ''
    );
  }

  return '';
}

/**
 * Manages OS clipboard writes with concealed/exclusion markers and hash-tracked auto-purge.
 */
export class ClipboardSecurityManager {
  private readonly clipboard: ClipboardLike;
  private readonly platform: NodeJS.Platform;
  private purgeTimer: NodeJS.Timeout | null = null;
  private trackedHash: string | null = null;

  constructor(clipboard: ClipboardLike, platform: NodeJS.Platform = process.platform) {
    this.clipboard = clipboard;
    this.platform = platform;
  }

  write(text: string, options: ClipboardWriteOptions): void {
    this.clearTimer();
    this.trackedHash = null;

    this.clipboard.writeText(text);

    if (!options.isSecret) {
      return;
    }

    this.applyConcealedMarkers();

    this.trackedHash = hashClipboardText(text);
    const delaySeconds =
      typeof options.purgeDelaySeconds === 'number' && options.purgeDelaySeconds > 0
        ? options.purgeDelaySeconds
        : DEFAULT_CLIPBOARD_PURGE_DELAY_SECONDS;

    this.purgeTimer = setTimeout(() => {
      this.purgeIfOwned();
    }, delaySeconds * 1000);
    if (typeof this.purgeTimer.unref === 'function') {
      this.purgeTimer.unref();
    }
  }

  /**
   * Clears the clipboard only if its current text hashes to the last secret written by this manager.
   * Always resets any pending auto-purge timer and tracked hash.
   */
  purgeIfOwned(): boolean {
    this.clearTimer();

    if (!this.trackedHash) {
      return false;
    }

    const expectedHash = this.trackedHash;
    this.trackedHash = null;

    try {
      const currentText = this.clipboard.readText();
      if (hashClipboardText(currentText) === expectedHash) {
        this.clipboard.clear();
        return true;
      }
    } catch {
      // Ignore clipboard read/clear errors in mock or restricted environments.
    }

    return false;
  }

  hasPendingPurge(): boolean {
    return this.trackedHash !== null;
  }

  private applyConcealedMarkers(): void {
    if (typeof this.clipboard.writeBuffer !== 'function') {
      return;
    }

    const markers = getConcealedFormats(this.platform);
    for (const { format, buffer } of markers) {
      try {
        this.clipboard.writeBuffer(format, buffer);
      } catch {
        // Ignore unsupported format writes so secret copying continues to work.
      }
    }
  }

  private clearTimer(): void {
    if (this.purgeTimer) {
      clearTimeout(this.purgeTimer);
      this.purgeTimer = null;
    }
  }
}
