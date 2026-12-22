import { spawn } from 'child_process';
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

export type AtomicConcealedWriter = (text: string, platform: NodeJS.Platform) => Promise<boolean>;

export interface ClipboardSecurityManagerOptions {
  atomicConcealedWriter?: AtomicConcealedWriter;
}

export const DEFAULT_CLIPBOARD_PURGE_DELAY_SECONDS = 30;
export const DEFAULT_ATOMIC_CLIPBOARD_TIMEOUT_MS = 3000;

/**
 * Single-line PowerShell STA script that writes UTF-8 text from stdin together with
 * Windows clipboard exclusion flags in a single atomic DataObject transaction.
 */
export const WINDOWS_CONCEALED_CLIPBOARD_SCRIPT =
  "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; " +
  "$text = [Console]::In.ReadToEnd(); " +
  "Add-Type -AssemblyName System.Windows.Forms; " +
  "$data = New-Object System.Windows.Forms.DataObject; " +
  "$data.SetData([System.Windows.Forms.DataFormats]::UnicodeText, $text); " +
  "$data.SetData('ExcludeClipboardContentFromMonitorProcessing', (New-Object System.IO.MemoryStream (,[byte[]]@(1,0,0,0)))); " +
  "$data.SetData('CanIncludeInClipboardHistory', (New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0)))); " +
  "$data.SetData('CanUploadToCloudClipboard', (New-Object System.IO.MemoryStream (,[byte[]]@(0,0,0,0)))); " +
  "[System.Windows.Forms.Clipboard]::SetDataObject($data, $true)";

/**
 * JXA script that writes UTF-8 text from stdin together with macOS NSPasteboard
 * concealed and transient markers in a single atomic pasteboard transaction.
 */
export const MACOS_CONCEALED_CLIPBOARD_SCRIPT =
  'ObjC.import("AppKit"); ' +
  'ObjC.import("Foundation"); ' +
  'var data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile; ' +
  'var str = $.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding); ' +
  'var text = str ? str.js : ""; ' +
  'var pb = $.NSPasteboard.generalPasteboard; ' +
  'pb.clearContents; ' +
  'pb.setStringForType(text, $.NSPasteboardTypeString); ' +
  'pb.setDataForType($.NSData.data, $("org.nspasteboard.ConcealedType")); ' +
  'pb.setDataForType($.NSData.data, $("org.nspasteboard.TransientType"));';

/**
 * Writes secret text and OS-native concealed/exclusion markers in one atomic OS clipboard transaction.
 * The secret is transmitted strictly via UTF-8 stdin (never command-line arguments).
 * Returns false on unsupported platforms (including Linux), timeout, or spawn/exit failure.
 */
export function writeConcealedAtomic(
  text: string,
  platform: NodeJS.Platform,
  timeoutMs: number = DEFAULT_ATOMIC_CLIPBOARD_TIMEOUT_MS
): Promise<boolean> {
  let command: string;
  let args: string[];

  if (platform === 'win32') {
    command = 'powershell.exe';
    args = ['-NoProfile', '-NonInteractive', '-STA', '-Command', WINDOWS_CONCEALED_CLIPBOARD_SCRIPT];
  } else if (platform === 'darwin') {
    command = 'osascript';
    args = ['-l', 'JavaScript', '-e', MACOS_CONCEALED_CLIPBOARD_SCRIPT];
  } else {
    // Linux (and other platforms): fall back to clipboard.writeText safely without clobbering text/plain.
    return Promise.resolve(false);
  }

  return new Promise<boolean>((resolve) => {
    let settled = false;
    let timer: NodeJS.Timeout | null = null;

    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      resolve(ok);
    };

    try {
      const child = spawn(command, args, {
        windowsHide: true,
        stdio: ['pipe', 'ignore', 'ignore'],
      });

      timer = setTimeout(() => {
        try {
          child.kill();
        } catch {
          // Ignore kill errors after timeout.
        }
        finish(false);
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }

      child.on('error', () => finish(false));
      child.on('close', (code) => finish(code === 0));

      if (child.stdin) {
        child.stdin.on('error', () => finish(false));
        child.stdin.end(text, 'utf8');
      } else {
        try {
          child.kill();
        } catch {
          // Ignore kill errors if stdin is unavailable.
        }
        finish(false);
      }
    } catch {
      finish(false);
    }
  });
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
 * Manages OS clipboard writes using atomic OS-native concealed transactions with
 * readback failsafe and hash-tracked auto-purge.
 */
export class ClipboardSecurityManager {
  private readonly clipboard: ClipboardLike;
  private readonly platform: NodeJS.Platform;
  private readonly atomicConcealedWriter: AtomicConcealedWriter;
  private purgeTimer: NodeJS.Timeout | null = null;
  private trackedHash: string | null = null;
  private writeGeneration = 0;

  constructor(
    clipboard: ClipboardLike,
    platform: NodeJS.Platform = process.platform,
    options: ClipboardSecurityManagerOptions = {}
  ) {
    this.clipboard = clipboard;
    this.platform = platform;
    this.atomicConcealedWriter = options.atomicConcealedWriter ?? writeConcealedAtomic;
  }

  async write(text: string, options: ClipboardWriteOptions): Promise<void> {
    const generation = ++this.writeGeneration;
    this.clearTimer();
    this.trackedHash = null;

    if (!options.isSecret) {
      this.clipboard.writeText(text);
      return;
    }

    let wroteAtomically = false;
    try {
      wroteAtomically = await this.atomicConcealedWriter(text, this.platform);
    } catch {
      wroteAtomically = false;
    }

    // Ignore stale async writes if a newer clipboard write superseded this one.
    if (generation !== this.writeGeneration) {
      return;
    }

    // Mandatory readback failsafe: never leave the clipboard empty or stale if the atomic writer failed.
    let matchesExpected = false;
    if (wroteAtomically) {
      try {
        matchesExpected = this.clipboard.readText() === text;
      } catch {
        matchesExpected = false;
      }
    }

    if (!matchesExpected) {
      this.clipboard.writeText(text);
    }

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

  private clearTimer(): void {
    if (this.purgeTimer) {
      clearTimeout(this.purgeTimer);
      this.purgeTimer = null;
    }
  }
}
