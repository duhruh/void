import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import type { VoidDropRecord } from './config';

export const VOID_DROP_SECRET_FIELDS = [
  'text',
  'aesKeyHex',
  'url',
  'preparedGpgPayload',
  'preparedEncryptedPayload',
  'signature',
  'senderSignature',
  'filePath',
  'fileToken',
] as const;

export interface VoidDropEncryptRecipientRequest {
  payloadBase64: string;
  mode: 'age' | 'age-pq' | 'openpgp';
  recipient: string;
}

export interface VoidDropEncryptRecipientResult {
  mode: 'age' | 'age-pq' | 'openpgp';
  ciphertextBase64: string;
  armoredText?: string;
  isPostQuantum: boolean;
  extension: '.age' | '.gpg';
}

export interface VoidDropSignOpenPgpRequest {
  payloadBase64: string;
  keyId?: string;
}

export type VoidDropSecretField = (typeof VOID_DROP_SECRET_FIELDS)[number];

export type VoidDropMetadata = Omit<VoidDropRecord, VoidDropSecretField>;

export interface VoidDropConsumeResult {
  record: VoidDropRecord;
  accessCount: number;
  maxAccess: number;
  consumed: boolean;
}

export interface SafeStorageLike {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
}

export interface VoidDropStoreOptions {
  persistenceFilePath?: string;
  safeStorage?: SafeStorageLike;
  strictRamOnly?: boolean;
}

interface EncryptedDropEnvelope {
  v: 1;
  wrappedKey: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

interface PersistedDropPayload {
  record: VoidDropRecord;
  fileBytesBase64?: string;
}

interface VoidDropRamEntry {
  record: VoidDropRecord;
  fileBytes?: Buffer;
}

/**
 * Overwrite a binary buffer in place with zeroes before dropping references.
 */
export function zeroizeBuffer(buf?: Uint8Array | Buffer): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

/**
 * Return a copy of a VoidDropRecord containing only non-sensitive metadata.
 * Removes text, aesKeyHex, url, preparedGpgPayload, preparedEncryptedPayload,
 * signature, senderSignature, filePath, and fileToken.
 */
export function stripDropSecrets(record: VoidDropRecord): VoidDropMetadata {
  const metadata: VoidDropMetadata = {
    sessionId: record.sessionId,
    name: record.name,
    isFile: record.isFile,
    size: record.size,
    created: record.created,
    expiresAt: record.expiresAt,
    status: record.status,
  };

  if (record.gpgSign !== undefined) metadata.gpgSign = record.gpgSign;
  if (record.gpgEncrypt !== undefined) metadata.gpgEncrypt = record.gpgEncrypt;
  if (record.recipientKeyId !== undefined) metadata.recipientKeyId = record.recipientKeyId;
  if (record.envelopeVersion !== undefined) metadata.envelopeVersion = record.envelopeVersion;
  if (record.recipientEncryptionMode !== undefined) {
    metadata.recipientEncryptionMode = record.recipientEncryptionMode;
  }
  if (record.signatureAlgorithm !== undefined) {
    metadata.signatureAlgorithm = record.signatureAlgorithm;
  }
  if (record.maxAccess !== undefined) metadata.maxAccess = record.maxAccess;
  if (record.accessCount !== undefined) metadata.accessCount = record.accessCount;
  if (record.consumedAt !== undefined) metadata.consumedAt = record.consumedAt;
  if (record.lastError !== undefined) metadata.lastError = record.lastError;
  if (record.remoteCleaned !== undefined) metadata.remoteCleaned = record.remoteCleaned;

  return metadata;
}

function clearRecordSecrets(record: VoidDropRecord): void {
  record.text = undefined;
  record.aesKeyHex = undefined;
  record.url = undefined;
  record.preparedGpgPayload = undefined;
  record.preparedEncryptedPayload = undefined;
  record.signature = undefined;
  record.senderSignature = undefined;
  record.filePath = undefined;
  record.fileToken = undefined;
}

function secureUnlink(filePath: string): void {
  try {
    if (fs.existsSync(filePath)) {
      try {
        const stat = fs.statSync(filePath);
        if (stat.size > 0) {
          fs.writeFileSync(filePath, Buffer.alloc(stat.size), { mode: 0o600 });
        }
      } catch {
        // Best-effort zero overwrite before unlink
      }
      fs.unlinkSync(filePath);
    }
  } catch (err: any) {
    if (err?.code !== 'ENOENT') {
      console.error('Failed to remove encrypted Void Drop file:', err);
    }
  }
}

/**
 * Main Process store for active Void Drop records and optional binary payloads.
 *
 * - Never writes secrets to `config.json`.
 * - By default (`strictRamOnly: false`), persists unconsumed/unexpired drops to a
 *   dedicated `void-drops.enc` file encrypted with AES-256-GCM whose random 256-bit
 *   key is wrapped by Electron's OS-keychain `safeStorage` API.
 * - If `safeStorage` is unavailable, gracefully falls back to RAM-only (never plaintext).
 * - When `strictRamOnly: true`, zero active drops remain, or `clearAll()` is called,
 *   the encrypted file is immediately zero-overwritten and unlinked.
 */
export class VoidDropRamStore {
  private entries = new Map<string, VoidDropRamEntry>();
  private persistenceFilePath?: string;
  private safeStorage?: SafeStorageLike;
  private strictRamOnly: boolean;
  private isShutDown = false;

  constructor(options: VoidDropStoreOptions = {}) {
    this.persistenceFilePath = options.persistenceFilePath;
    this.safeStorage = options.safeStorage;
    this.strictRamOnly = !!options.strictRamOnly;
  }

  configurePersistence(options: VoidDropStoreOptions): void {
    if (options.persistenceFilePath !== undefined) {
      this.persistenceFilePath = options.persistenceFilePath;
    }
    if (options.safeStorage !== undefined) {
      this.safeStorage = options.safeStorage;
    }
    if (options.strictRamOnly !== undefined) {
      this.strictRamOnly = !!options.strictRamOnly;
    }
    this.isShutDown = false;
    if (this.strictRamOnly) {
      this.deletePersistenceFile();
    }
  }

  setStrictRamOnly(strict: boolean): void {
    this.strictRamOnly = !!strict;
    if (this.strictRamOnly) {
      this.deletePersistenceFile();
    } else if (!this.isShutDown) {
      this.persistToDisk();
    }
  }

  private canPersist(): boolean {
    try {
      return (
        !this.strictRamOnly &&
        !!this.persistenceFilePath &&
        !!this.safeStorage &&
        this.safeStorage.isEncryptionAvailable()
      );
    } catch {
      return false;
    }
  }

  private deletePersistenceFile(): void {
    if (!this.persistenceFilePath) return;
    secureUnlink(`${this.persistenceFilePath}.tmp`);
    secureUnlink(this.persistenceFilePath);
  }

  private persistToDisk(): void {
    if (!this.persistenceFilePath) return;

    if (this.strictRamOnly) {
      this.deletePersistenceFile();
      return;
    }

    if (!this.canPersist()) {
      // safeStorage unavailable: fall back strictly to RAM-only (never write plaintext)
      return;
    }

    const now = Date.now();
    const activeItems: PersistedDropPayload[] = [];
    for (const entry of this.entries.values()) {
      if (entry.record.status === 'consumed' || entry.record.status === 'failed') continue;
      if (now >= entry.record.expiresAt) continue;
      activeItems.push({
        record: { ...entry.record },
        ...(entry.fileBytes && entry.fileBytes.byteLength > 0
          ? { fileBytesBase64: entry.fileBytes.toString('base64') }
          : {}),
      });
    }

    if (activeItems.length === 0) {
      this.deletePersistenceFile();
      return;
    }

    const filePath = this.persistenceFilePath;
    const tempFile = `${filePath}.tmp`;
    const rawKey = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);
    let plaintext: Buffer | undefined;

    try {
      plaintext = Buffer.from(JSON.stringify(activeItems), 'utf-8');
      const cipher = crypto.createCipheriv('aes-256-gcm', rawKey, iv);
      const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      const wrappedKey = this.safeStorage!.encryptString(rawKey.toString('hex'));

      const envelope: EncryptedDropEnvelope = {
        v: 1,
        wrappedKey: wrappedKey.toString('base64'),
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        ciphertext: ciphertext.toString('base64'),
      };

      const dir = path.dirname(filePath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(tempFile, JSON.stringify(envelope), { encoding: 'utf-8', mode: 0o600 });
      fs.renameSync(tempFile, filePath);
    } catch (err) {
      secureUnlink(tempFile);
      console.error('Failed to persist encrypted Void Drops:', err);
    } finally {
      zeroizeBuffer(rawKey);
      zeroizeBuffer(plaintext);
    }
  }

  hydrateFromDisk(now: number = Date.now()): number {
    this.isShutDown = false;
    if (!this.persistenceFilePath) return 0;

    if (this.strictRamOnly) {
      this.deletePersistenceFile();
      return 0;
    }

    if (!this.canPersist()) {
      return 0;
    }

    if (!fs.existsSync(this.persistenceFilePath)) {
      return 0;
    }

    let rawKey: Buffer | undefined;
    let plaintext: Buffer | undefined;
    let loadedCount = 0;
    let needsRepersist = false;

    try {
      const rawContent = fs.readFileSync(this.persistenceFilePath, 'utf-8');
      const envelope = JSON.parse(rawContent) as Partial<EncryptedDropEnvelope>;
      if (
        envelope?.v !== 1 ||
        typeof envelope.wrappedKey !== 'string' ||
        typeof envelope.iv !== 'string' ||
        typeof envelope.tag !== 'string' ||
        typeof envelope.ciphertext !== 'string'
      ) {
        throw new Error('Invalid encrypted Void Drop envelope format.');
      }

      const keyHex = this.safeStorage!.decryptString(Buffer.from(envelope.wrappedKey, 'base64'));
      rawKey = Buffer.from(keyHex, 'hex');
      if (rawKey.length !== 32) {
        throw new Error('Invalid decrypted Void Drop encryption key length.');
      }

      const iv = Buffer.from(envelope.iv, 'base64');
      const tag = Buffer.from(envelope.tag, 'base64');
      const ciphertext = Buffer.from(envelope.ciphertext, 'base64');

      const decipher = crypto.createDecipheriv('aes-256-gcm', rawKey, iv);
      decipher.setAuthTag(tag);
      plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

      const parsed = JSON.parse(plaintext.toString('utf-8'));
      if (!Array.isArray(parsed)) {
        throw new Error('Decrypted Void Drop payload is not an array.');
      }

      for (const item of parsed as PersistedDropPayload[]) {
        const rec = item?.record;
        if (!rec || typeof rec.sessionId !== 'string' || typeof rec.expiresAt !== 'number') {
          needsRepersist = true;
          continue;
        }
        if (rec.status === 'consumed' || rec.status === 'failed' || now >= rec.expiresAt) {
          needsRepersist = true;
          continue;
        }
        const existing = this.entries.get(rec.sessionId);
        if (existing?.fileBytes) {
          zeroizeBuffer(existing.fileBytes);
        }
        const fileBytes =
          typeof item.fileBytesBase64 === 'string' && item.fileBytesBase64.length > 0
            ? Buffer.from(item.fileBytesBase64, 'base64')
            : undefined;
        this.entries.set(rec.sessionId, {
          record: { ...rec },
          fileBytes,
        });
        loadedCount += 1;
      }
    } catch (err) {
      console.error('Failed to hydrate encrypted Void Drops, clearing file:', err);
      this.deletePersistenceFile();
      return 0;
    } finally {
      zeroizeBuffer(rawKey);
      zeroizeBuffer(plaintext);
    }

    if (needsRepersist) {
      this.persistToDisk();
    }

    return loadedCount;
  }

  private zeroizeEntry(entry: VoidDropRamEntry): void {
    zeroizeBuffer(entry.fileBytes);
    entry.fileBytes = undefined;
    clearRecordSecrets(entry.record);
  }

  list(): VoidDropRecord[] {
    return Array.from(this.entries.values())
      .map((entry) => ({ ...entry.record }))
      .sort((a, b) => b.created - a.created);
  }

  get(sessionId: string): VoidDropRecord | undefined {
    const entry = this.entries.get(sessionId);
    return entry ? { ...entry.record } : undefined;
  }

  /**
   * Returns the internal binary Buffer reference for testing or internal main-process use.
   */
  getFileBytes(sessionId: string): Buffer | undefined {
    return this.entries.get(sessionId)?.fileBytes;
  }

  /**
   * Returns base64-encoded file bytes stored in memory for a drop, or null if absent.
   * Allows the renderer to re-host active file drops seamlessly after an app restart.
   */
  getFileBytesBase64(sessionId: string): string | null {
    const buf = this.entries.get(sessionId)?.fileBytes;
    if (!buf || buf.byteLength === 0) return null;
    return buf.toString('base64');
  }

  upsert(record: VoidDropRecord, fileBytesBase64?: string): VoidDropRecord {
    this.isShutDown = false;
    const existing = this.entries.get(record.sessionId);
    let nextFileBytes: Buffer | undefined;

    if (fileBytesBase64 !== undefined) {
      if (existing?.fileBytes) {
        zeroizeBuffer(existing.fileBytes);
      }
      nextFileBytes = fileBytesBase64.length > 0 ? Buffer.from(fileBytesBase64, 'base64') : Buffer.alloc(0);
    } else if (existing?.fileBytes) {
      nextFileBytes = existing.fileBytes;
    }

    const clonedRecord: VoidDropRecord = { ...record };
    if (clonedRecord.status === 'consumed') {
      zeroizeBuffer(nextFileBytes);
      nextFileBytes = undefined;
      clearRecordSecrets(clonedRecord);
    }

    this.entries.set(record.sessionId, {
      record: clonedRecord,
      fileBytes: nextFileBytes,
    });

    this.persistToDisk();
    return { ...clonedRecord };
  }

  update(sessionId: string, patch: Partial<VoidDropRecord>): VoidDropRecord | undefined {
    const entry = this.entries.get(sessionId);
    if (!entry) return undefined;

    entry.record = {
      ...entry.record,
      ...patch,
      sessionId: entry.record.sessionId,
    };

    if (entry.record.status === 'consumed') {
      this.zeroizeEntry(entry);
    }

    this.persistToDisk();
    return { ...entry.record };
  }

  consume(sessionId: string): VoidDropConsumeResult | undefined {
    const entry = this.entries.get(sessionId);
    if (!entry) return undefined;

    const maxAccess = Math.max(1, entry.record.maxAccess || 1);
    const currentCount = entry.record.accessCount || 0;
    const nextCount = entry.record.status === 'consumed' ? currentCount : currentCount + 1;
    const consumed = entry.record.status === 'consumed' || nextCount >= maxAccess;

    entry.record.accessCount = nextCount;
    if (consumed) {
      entry.record.status = 'consumed';
      entry.record.consumedAt = entry.record.consumedAt || Date.now();
      entry.record.lastError = undefined;
      this.zeroizeEntry(entry);
    } else {
      entry.record.status = 'pending';
      entry.record.lastError = undefined;
    }

    this.persistToDisk();
    return {
      record: { ...entry.record },
      accessCount: nextCount,
      maxAccess,
      consumed,
    };
  }

  remove(sessionId: string): boolean {
    const entry = this.entries.get(sessionId);
    if (!entry) return false;

    this.zeroizeEntry(entry);
    this.entries.delete(sessionId);
    this.persistToDisk();
    return true;
  }

  purgeExpired(now: number = Date.now()): string[] {
    const purgedIds: string[] = [];
    for (const [sessionId, entry] of this.entries.entries()) {
      if (entry.record.status !== 'consumed' && now >= entry.record.expiresAt) {
        this.zeroizeEntry(entry);
        this.entries.delete(sessionId);
        purgedIds.push(sessionId);
      }
    }
    if (purgedIds.length > 0) {
      this.persistToDisk();
    }
    return purgedIds;
  }

  clearAll(): number {
    const count = this.entries.size;
    for (const entry of this.entries.values()) {
      this.zeroizeEntry(entry);
    }
    this.entries.clear();
    this.deletePersistenceFile();
    return count;
  }

  /**
   * Idempotent shutdown hook:
   * - If `strictRamOnly` is true: wipes both RAM and any encrypted file on disk.
   * - If `strictRamOnly` is false: flushes active drops to encrypted `void-drops.enc`,
   *   then zeroizes all in-memory buffers/records so RAM is clean on exit.
   */
  shutdown(): void {
    if (this.isShutDown) {
      for (const entry of this.entries.values()) {
        this.zeroizeEntry(entry);
      }
      this.entries.clear();
      if (this.strictRamOnly) {
        this.deletePersistenceFile();
      }
      return;
    }

    this.isShutDown = true;
    if (this.strictRamOnly) {
      this.clearAll();
      return;
    }

    this.persistToDisk();
    for (const entry of this.entries.values()) {
      this.zeroizeEntry(entry);
    }
    this.entries.clear();
  }
}
