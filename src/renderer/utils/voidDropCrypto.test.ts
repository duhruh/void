import { describe, it, expect, vi } from 'vitest';
import {
  bytesToBase64,
  base64ToBytes,
  utf8ToBase64,
  generateAesKeyHex,
  generateSecureId,
  encryptAesGcm,
  decryptAesGcm,
  sha256Hex,
  prepareGpgArtifacts,
  buildEncryptedWirePayload,
} from './voidDropCrypto';
import type { VoidDropRecord } from '../../main/config';

describe('voidDropCrypto', () => {
  it('round-trips binary bytes and UTF-8 strings (including emoji) through base64', () => {
    const text = 'Void Drop secret 🔐🚀 café naïve 日本語';
    const b64 = utf8ToBase64(text);
    const decoded = new TextDecoder().decode(base64ToBytes(b64));
    expect(decoded).toBe(text);

    // Multi-chunk (> 32KB) binary buffer
    const big = new Uint8Array(70000);
    for (let i = 0; i < big.length; i++) {
      big[i] = i % 256;
    }
    const bigB64 = bytesToBase64(big);
    const bigDecoded = base64ToBytes(bigB64);
    expect(bigDecoded.byteLength).toBe(big.byteLength);
    expect(bigDecoded[0]).toBe(0);
    expect(bigDecoded[69999]).toBe(69999 % 256);
  });

  it('generates valid hex keys and secure IDs', () => {
    const key = generateAesKeyHex();
    expect(key).toMatch(/^[0-9a-f]{64}$/);

    const id = generateSecureId(16);
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    expect(generateSecureId(16)).not.toBe(id);
  });

  it('encrypts and decrypts with AES-256-GCM and rejects tampered ciphertext', async () => {
    const keyHex = generateAesKeyHex();
    const plaintext = new TextEncoder().encode('top-secret payload');
    const encrypted = await encryptAesGcm(plaintext, keyHex);
    expect(encrypted.byteLength).toBeGreaterThan(12 + plaintext.byteLength);

    const decrypted = await decryptAesGcm(encrypted, keyHex);
    expect(new TextDecoder().decode(decrypted)).toBe('top-secret payload');

    const tampered = new Uint8Array(encrypted);
    tampered[tampered.length - 1] ^= 0xff;
    await expect(decryptAesGcm(tampered, keyHex)).rejects.toThrow();
  });

  it('computes SHA-256 hex digest deterministically', async () => {
    const data = new TextEncoder().encode('hello');
    const hash = await sha256Hex(data);
    expect(hash).toBe('2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824');
  });

  const makeMockGpg = () => ({
    check: vi.fn().mockResolvedValue({ available: true, secretKeyCount: 1, publicKeyCount: 1 }),
    listKeys: vi.fn().mockResolvedValue([{ keyId: 'KEY1234567890ABCD', uid: 'Test User' }]),
    sign: vi.fn().mockResolvedValue('-----BEGIN PGP SIGNED MESSAGE-----'),
    signDetached: vi.fn().mockResolvedValue('-----BEGIN PGP SIGNATURE-----\nMOCKSIG\n-----END PGP SIGNATURE-----'),
    encrypt: vi.fn().mockResolvedValue('-----BEGIN PGP MESSAGE-----\nMOCKENC\n-----END PGP MESSAGE-----'),
  });

  const makeDrop = (overrides: Partial<VoidDropRecord>): VoidDropRecord => ({
    sessionId: generateSecureId(16),
    name: 'Note',
    isFile: false,
    size: 12,
    created: Date.now(),
    expiresAt: Date.now() + 3600000,
    url: 'https://duhruh.me/void/drop.html#test',
    status: 'pending',
    aesKeyHex: generateAesKeyHex(),
    ...overrides,
  });

  it('handles all 6 payload combinations and ALWAYS AES-GCM encrypts wire bytes while calling GPG once', async () => {
    const cases: Array<{
      label: string;
      isFile: boolean;
      gpgSign: boolean;
      gpgEncrypt: boolean;
      expectedDecrypted: string;
      expectSig: boolean;
      expectGpgCalls: { encrypt: number; signDetached: number; sign: number };
    }> = [
      {
        label: 'plain text',
        isFile: false,
        gpgSign: false,
        gpgEncrypt: false,
        expectedDecrypted: 'hello void',
        expectSig: false,
        expectGpgCalls: { encrypt: 0, signDetached: 0, sign: 0 },
      },
      {
        label: 'GPG-signed text (detached sig + AES-GCM)',
        isFile: false,
        gpgSign: true,
        gpgEncrypt: false,
        expectedDecrypted: 'hello void',
        expectSig: true,
        expectGpgCalls: { encrypt: 0, signDetached: 1, sign: 0 },
      },
      {
        label: 'GPG-encrypted text (+ AES-GCM)',
        isFile: false,
        gpgSign: false,
        gpgEncrypt: true,
        expectedDecrypted: '-----BEGIN PGP MESSAGE-----\nMOCKENC\n-----END PGP MESSAGE-----',
        expectSig: false,
        expectGpgCalls: { encrypt: 1, signDetached: 0, sign: 0 },
      },
      {
        label: 'GPG-encrypted + signed text (+ AES-GCM)',
        isFile: false,
        gpgSign: true,
        gpgEncrypt: true,
        expectedDecrypted: '-----BEGIN PGP MESSAGE-----\nMOCKENC\n-----END PGP MESSAGE-----',
        expectSig: true,
        expectGpgCalls: { encrypt: 1, signDetached: 1, sign: 0 },
      },
      {
        label: 'plain file',
        isFile: true,
        gpgSign: false,
        gpgEncrypt: false,
        expectedDecrypted: 'hello file',
        expectSig: false,
        expectGpgCalls: { encrypt: 0, signDetached: 0, sign: 0 },
      },
      {
        label: 'GPG-signed file (+ AES-GCM)',
        isFile: true,
        gpgSign: true,
        gpgEncrypt: false,
        expectedDecrypted: 'hello file',
        expectSig: true,
        expectGpgCalls: { encrypt: 0, signDetached: 1, sign: 0 },
      },
    ];

    for (const c of cases) {
      const gpg = makeMockGpg();
      const fileBytes = c.isFile ? new TextEncoder().encode('hello file') : undefined;
      const text = c.isFile ? undefined : 'hello void';

      const artifacts = await prepareGpgArtifacts({
        isFile: c.isFile,
        text,
        fileBytes,
        gpgSign: c.gpgSign,
        gpgEncrypt: c.gpgEncrypt,
        recipientKeyId: 'KEY1234567890ABCD',
        gpgApi: gpg,
      });

      expect(gpg.encrypt).toHaveBeenCalledTimes(c.expectGpgCalls.encrypt);
      expect(gpg.signDetached).toHaveBeenCalledTimes(c.expectGpgCalls.signDetached);
      expect(gpg.sign).toHaveBeenCalledTimes(c.expectGpgCalls.sign);
      expect(Boolean(artifacts.signature)).toBe(c.expectSig);

      const drop = makeDrop({
        isFile: c.isFile,
        text,
        gpgSign: c.gpgSign,
        gpgEncrypt: c.gpgEncrypt,
        ...artifacts,
      });

      const { encryptedBytes, sha256 } = await buildEncryptedWirePayload(drop, fileBytes);
      expect(await sha256Hex(encryptedBytes)).toBe(sha256);

      const decrypted = await decryptAesGcm(encryptedBytes, drop.aesKeyHex!);
      expect(new TextDecoder().decode(decrypted)).toBe(c.expectedDecrypted);
    }
  });

  it('reads file payloads via readFileByToken and ignores legacy filePath', async () => {
    const readFileByToken = vi.fn().mockResolvedValue(btoa('tokenized-file'));
    const dropWithToken = makeDrop({
      isFile: true,
      fileToken: 'abc123token',
      filePath: '/should/not/be/used',
    });

    const { encryptedBytes, sha256 } = await buildEncryptedWirePayload(
      dropWithToken,
      undefined,
      readFileByToken
    );
    expect(readFileByToken).toHaveBeenCalledWith('abc123token');
    expect(await sha256Hex(encryptedBytes)).toBe(sha256);
    const decrypted = await decryptAesGcm(encryptedBytes, dropWithToken.aesKeyHex!);
    expect(new TextDecoder().decode(decrypted)).toBe('tokenized-file');

    // Missing reader callback rejects tokenized drop
    await expect(buildEncryptedWirePayload(dropWithToken)).rejects.toThrow(/token reader/i);

    // Legacy filePath without fileToken is never read
    const legacyDrop = makeDrop({
      isFile: true,
      filePath: '/etc/passwd',
    });
    await expect(
      buildEncryptedWirePayload(legacyDrop, undefined, readFileByToken)
    ).rejects.toThrow(/File data is missing/i);
  });
});
