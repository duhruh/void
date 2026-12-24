import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CloudKeyStore, type SafeStorageLike } from './cloudKeyStore';
import { AiSecurityError } from './types';

function makeMockSafeStorage(available = true): SafeStorageLike {
  return {
    isEncryptionAvailable: () => available,
    encryptString: (plainText: string) => {
      // Reversible deterministic test cipher (XOR 0x5a) so plaintext never appears on disk.
      const buf = Buffer.from(plainText, 'utf-8');
      return Buffer.from(buf.map((b) => b ^ 0x5a));
    },
    decryptString: (encrypted: Buffer) => {
      return Buffer.from(encrypted.map((b) => b ^ 0x5a)).toString('utf-8');
    },
  };
}

describe('CloudKeyStore', () => {
  let tmpDir: string;
  let filePath: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-cloud-keys-test-'));
    filePath = path.join(tmpDir, 'ai-cloud-keys.enc');
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('encrypts API keys atomically with zero plaintext on disk and persists across instances', () => {
    const secret = 'sk-proj-super-secret-value-1234567890';
    const store1 = new CloudKeyStore({ filePath, safeStorage: makeMockSafeStorage(true) });

    expect(store1.hasKey('cloud-metadata')).toBe(false);
    expect(store1.getKey('cloud-metadata')).toBeNull();

    store1.setKey('cloud-metadata', secret);
    expect(store1.hasKey('cloud-metadata')).toBe(true);
    expect(fs.existsSync(filePath)).toBe(true);
    expect(fs.existsSync(`${filePath}.tmp`)).toBe(false);

    const diskContents = fs.readFileSync(filePath, 'utf-8');
    expect(diskContents).not.toContain(secret);
    expect(diskContents).not.toContain('super-secret-value');

    const store2 = new CloudKeyStore({ filePath, safeStorage: makeMockSafeStorage(true) });
    expect(store2.getKey('cloud-metadata')).toBe(secret);
  });

  it('fails closed without writing plaintext when safeStorage is unavailable', () => {
    const store = new CloudKeyStore({ filePath, safeStorage: makeMockSafeStorage(false) });

    expect(() => store.setKey('cloud-metadata', 'sk-test-secret')).toThrow(AiSecurityError);
    expect(fs.existsSync(filePath)).toBe(false);
    expect(store.hasKey('cloud-metadata')).toBe(false);

    // If an encrypted file already exists, getKey also fails closed when encryption is unavailable
    const writable = new CloudKeyStore({ filePath, safeStorage: makeMockSafeStorage(true) });
    writable.setKey('cloud-metadata', 'sk-persisted-secret');
    expect(() => store.getKey('cloud-metadata')).toThrow(AiSecurityError);
  });

  it('supports clearKey (deleting empty file) and clearAll', () => {
    const store = new CloudKeyStore({ filePath, safeStorage: makeMockSafeStorage(true) });
    store.setKey('cloud-metadata', 'sk-one');
    store.setKey('secondary', 'sk-two');

    expect(store.clearKey('cloud-metadata')).toBe(true);
    expect(store.hasKey('cloud-metadata')).toBe(false);
    expect(store.hasKey('secondary')).toBe(true);
    expect(fs.existsSync(filePath)).toBe(true);

    expect(store.clearKey('missing')).toBe(false);
    store.clearAll();
    expect(store.hasKey('secondary')).toBe(false);
    expect(fs.existsSync(filePath)).toBe(false);
  });

  it('rejects invalid providerId and empty or newline-containing keys', () => {
    const store = new CloudKeyStore({ filePath, safeStorage: makeMockSafeStorage(true) });
    expect(() => store.setKey('../escape', 'sk-valid')).toThrow(AiSecurityError);
    expect(() => store.setKey('cloud-metadata', '   ')).toThrow(AiSecurityError);
    expect(() => store.setKey('cloud-metadata', 'sk-abc\ndef')).toThrow(AiSecurityError);
  });
});
