import * as fs from 'fs';
import * as path from 'path';
import { AiSecurityError } from './types';

export const DEFAULT_CLOUD_KEYS_FILENAME = 'ai-cloud-keys.enc';

export interface SafeStorageLike {
  isEncryptionAvailable(): boolean;
  encryptString(plainText: string): Buffer;
  decryptString(encrypted: Buffer): string;
}

interface EncryptedKeyEnvelope {
  version: 1;
  cipher: 'safeStorage';
  /** Map of providerId -> base64(safeStorage.encryptString(apiKey)). Never plaintext. */
  keys: Record<string, string>;
}

export interface CloudKeyStoreOptions {
  filePath: string;
  safeStorage?: SafeStorageLike;
}

const PROVIDER_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,64}$/;
const CONTROL_LINE_BREAK_PATTERN = /[\r\n\0]/;

function assertValidProviderId(providerId: string): string {
  if (typeof providerId !== 'string') {
    throw new AiSecurityError('INVALID_PAYLOAD', 'providerId must be a string.');
  }
  const trimmed = providerId.trim();
  if (!PROVIDER_ID_PATTERN.test(trimmed)) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'providerId contains invalid characters or length.'
    );
  }
  return trimmed;
}

/**
 * Main-process encrypted API key store for Tier-2 cloud metadata AI providers.
 *
 * Security invariants:
 * - Encrypts every API key via Electron `safeStorage` (OS keychain / DPAPI).
 * - Persists atomically to `ai-cloud-keys.enc` via temp-file + rename (`0o600`).
 * - Fails closed if `safeStorage` is unavailable; never writes plaintext to disk
 *   or `config.json`.
 * - API keys are never exposed to renderer IPC responses or error messages.
 */
export class CloudKeyStore {
  private readonly filePath: string;
  private readonly safeStorage?: SafeStorageLike;

  constructor(options: CloudKeyStoreOptions) {
    this.filePath = options.filePath;
    this.safeStorage = options.safeStorage;
  }

  private assertEncryptionAvailable(): SafeStorageLike {
    if (!this.safeStorage || !this.safeStorage.isEncryptionAvailable()) {
      throw new AiSecurityError(
        'PROVIDER_UNAVAILABLE',
        'OS keychain encryption (safeStorage) is unavailable; refusing to store or read cloud API keys.'
      );
    }
    return this.safeStorage;
  }

  private readEnvelope(): EncryptedKeyEnvelope {
    if (!fs.existsSync(this.filePath)) {
      return { version: 1, cipher: 'safeStorage', keys: {} };
    }
    const raw = fs.readFileSync(this.filePath, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<EncryptedKeyEnvelope>;
    if (
      parsed &&
      parsed.version === 1 &&
      parsed.cipher === 'safeStorage' &&
      parsed.keys &&
      typeof parsed.keys === 'object' &&
      !Array.isArray(parsed.keys)
    ) {
      const cleanKeys: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed.keys)) {
        if (PROVIDER_ID_PATTERN.test(k) && typeof v === 'string' && v.length > 0) {
          cleanKeys[k] = v;
        }
      }
      return { version: 1, cipher: 'safeStorage', keys: cleanKeys };
    }
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Encrypted cloud key store file has an invalid format.'
    );
  }

  private writeEnvelopeAtomic(envelope: EncryptedKeyEnvelope): void {
    const dir = path.dirname(this.filePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    }
    const tempPath = `${this.filePath}.tmp`;
    try {
      fs.writeFileSync(tempPath, JSON.stringify(envelope, null, 2), {
        encoding: 'utf-8',
        mode: 0o600,
      });
      fs.renameSync(tempPath, this.filePath);
    } catch (err) {
      try {
        if (fs.existsSync(tempPath)) fs.unlinkSync(tempPath);
      } catch {
        // Ignore cleanup errors
      }
      throw err;
    }
  }

  setKey(providerId: string, apiKey: string): void {
    const id = assertValidProviderId(providerId);
    if (typeof apiKey !== 'string' || CONTROL_LINE_BREAK_PATTERN.test(apiKey)) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Cloud API key is invalid.');
    }
    const trimmedKey = apiKey.trim();
    if (!trimmedKey) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Cloud API key must be non-empty.');
    }

    const storage = this.assertEncryptionAvailable();
    const encrypted = storage.encryptString(trimmedKey);
    const envelope = fs.existsSync(this.filePath)
      ? this.readEnvelope()
      : { version: 1 as const, cipher: 'safeStorage' as const, keys: {} };
    envelope.keys[id] = encrypted.toString('base64');
    this.writeEnvelopeAtomic(envelope);
  }

  getKey(providerId: string): string | null {
    const id = assertValidProviderId(providerId);
    if (!fs.existsSync(this.filePath)) {
      return null;
    }
    const envelope = this.readEnvelope();
    const encoded = envelope.keys[id];
    if (!encoded) {
      return null;
    }
    const storage = this.assertEncryptionAvailable();
    try {
      const decrypted = storage.decryptString(Buffer.from(encoded, 'base64'));
      return decrypted || null;
    } catch {
      throw new AiSecurityError(
        'PROVIDER_UNAVAILABLE',
        'Failed to decrypt stored cloud API key via OS keychain.'
      );
    }
  }

  hasKey(providerId: string): boolean {
    const id = assertValidProviderId(providerId);
    try {
      if (!fs.existsSync(this.filePath)) {
        return false;
      }
      const envelope = this.readEnvelope();
      return Boolean(envelope.keys[id]);
    } catch {
      return false;
    }
  }

  clearKey(providerId: string): boolean {
    const id = assertValidProviderId(providerId);
    if (!fs.existsSync(this.filePath)) {
      return false;
    }
    const envelope = this.readEnvelope();
    if (!(id in envelope.keys)) {
      return false;
    }
    delete envelope.keys[id];
    if (Object.keys(envelope.keys).length === 0) {
      fs.unlinkSync(this.filePath);
    } else {
      this.writeEnvelopeAtomic(envelope);
    }
    return true;
  }

  clearAll(): void {
    const tempPath = `${this.filePath}.tmp`;
    if (fs.existsSync(this.filePath)) {
      fs.unlinkSync(this.filePath);
    }
    if (fs.existsSync(tempPath)) {
      fs.unlinkSync(tempPath);
    }
  }
}
