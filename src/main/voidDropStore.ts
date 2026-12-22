import type { VoidDropRecord } from './config';

export const VOID_DROP_SECRET_FIELDS = [
  'text',
  'aesKeyHex',
  'url',
  'preparedGpgPayload',
  'signature',
  'filePath',
] as const;

export type VoidDropSecretField = (typeof VOID_DROP_SECRET_FIELDS)[number];

export type VoidDropMetadata = Omit<VoidDropRecord, VoidDropSecretField>;

export interface VoidDropConsumeResult {
  record: VoidDropRecord;
  accessCount: number;
  maxAccess: number;
  consumed: boolean;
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
 * Removes text, aesKeyHex, url, preparedGpgPayload, signature, and filePath.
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
  record.signature = undefined;
  record.filePath = undefined;
}

/**
 * Volatile Main-Process-only RAM store for active Void Drop records and optional
 * binary payloads. Never persists secrets to disk and explicitly overwrites binary
 * buffers with zeroes when drops are consumed, removed, expired, or cleared.
 */
export class VoidDropRamStore {
  private entries = new Map<string, VoidDropRamEntry>();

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

  upsert(record: VoidDropRecord, fileBytesBase64?: string): VoidDropRecord {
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
    return purgedIds;
  }

  clearAll(): number {
    const count = this.entries.size;
    for (const entry of this.entries.values()) {
      this.zeroizeEntry(entry);
    }
    this.entries.clear();
    return count;
  }
}
