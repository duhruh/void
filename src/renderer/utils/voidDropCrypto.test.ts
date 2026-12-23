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
  prepareRecipientEncryption,
  inspectAgeRecipientInput,
  buildEnvelopeV3Header,
  parseEnvelopeHeader,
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

  describe('Envelope v3', () => {
    const sampleAge = 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
    const sampleAgePq = 'age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';

    it('classifies standard age, post-quantum age1pq1, and invalid recipients', () => {
      expect(inspectAgeRecipientInput(sampleAge)).toEqual({
        valid: true,
        isPostQuantum: false,
        mode: 'age',
      });
      expect(inspectAgeRecipientInput(sampleAgePq)).toEqual({
        valid: true,
        isPostQuantum: true,
        mode: 'age-pq',
      });
      expect(inspectAgeRecipientInput('not-a-key')).toEqual({
        valid: false,
        isPostQuantum: false,
        mode: null,
      });
      expect(inspectAgeRecipientInput('AGE1pq1mixedcase')).toEqual({
        valid: false,
        isPostQuantum: false,
        mode: null,
      });
    });

    it('prepares and builds Envelope v3 headers for none, age, age-pq, and openpgp', async () => {
      // 1. none (Link Key Only) — zero recipient encryption IPC calls, plaintextDigest included
      const noneResult = await prepareRecipientEncryption({
        isFile: false,
        text: 'plain v3 secret',
        mode: 'none',
      });
      expect(noneResult.recipientEncryptionMode).toBe('none');

      const noneDrop = makeDrop({
        text: 'plain v3 secret',
        envelopeVersion: 3,
        ...noneResult,
      });
      const noneWire = await buildEncryptedWirePayload(noneDrop);
      expect(noneWire.plaintextSha256).toBe(
        await sha256Hex(new TextEncoder().encode('plain v3 secret'))
      );

      const noneHeader = buildEnvelopeV3Header({
        drop: noneDrop,
        totalEncryptedBytes: noneWire.encryptedBytes.byteLength,
        sha256: noneWire.sha256,
        plaintextSha256: noneWire.plaintextSha256,
      });
      expect(noneHeader.envelopeVersion).toBe(3);
      expect(noneHeader.memorySafety).toEqual({
        ramOnlySender: true,
        zeroizedAfterSend: true,
      });
      expect(noneHeader.integrity).toMatchObject({
        algorithm: 'sha256',
        ciphertextDigest: noneWire.sha256,
        plaintextDigest: noneWire.plaintextSha256,
        aead: 'aes-256-gcm',
        ephemeralKex: 'url-fragment-aes256',
      });
      expect(noneHeader.recipientEncryption.mode).toBe('none');
      expect(noneHeader.senderSignature.algorithm).toBe('none');
      expect(noneHeader.isGpgEncrypted).toBe(false);
      expect(noneHeader.isGpgSigned).toBe(false);

      // 2. age (standard X25519)
      const mockAgeBytes = new Uint8Array([10, 20, 30, 40, 50]);
      const mockEncryptApi = vi.fn().mockResolvedValueOnce({
        mode: 'age',
        ciphertextBase64: bytesToBase64(mockAgeBytes),
        isPostQuantum: false,
        extension: '.age',
      });
      const ageResult = await prepareRecipientEncryption({
        isFile: false,
        text: 'age secret',
        mode: 'age',
        recipient: sampleAge,
        encryptForRecipientApi: mockEncryptApi,
      });
      expect(ageResult.recipientEncryptionMode).toBe('age');
      expect(ageResult.isPostQuantum).toBe(false);

      const ageDrop = makeDrop({
        envelopeVersion: 3,
        ...ageResult,
      });
      const ageWire = await buildEncryptedWirePayload(ageDrop);
      expect(ageWire.plaintextSha256).toBeUndefined();
      const decryptedAge = new Uint8Array(await decryptAesGcm(ageWire.encryptedBytes, ageDrop.aesKeyHex!));
      expect(Array.from(decryptedAge)).toEqual([10, 20, 30, 40, 50]);

      const ageHeader = buildEnvelopeV3Header({
        drop: ageDrop,
        totalEncryptedBytes: ageWire.encryptedBytes.byteLength,
        sha256: ageWire.sha256,
        plaintextSha256: ageWire.plaintextSha256,
      });
      expect(ageHeader.recipientEncryption).toEqual({
        mode: 'age',
        recipient: sampleAge,
        isPostQuantum: false,
        extension: '.age',
      });
      expect(ageHeader.integrity.plaintextDigest).toBeUndefined();
      expect(ageHeader.isGpgEncrypted).toBe(false);

      // 3. age-pq (hybrid ML-KEM-768 + X25519)
      const mockPqApi = vi.fn().mockResolvedValueOnce({
        mode: 'age-pq',
        ciphertextBase64: bytesToBase64(new Uint8Array([99, 88, 77])),
        isPostQuantum: true,
        extension: '.age',
      });
      const pqResult = await prepareRecipientEncryption({
        isFile: false,
        text: 'pq secret',
        mode: 'age',
        recipient: sampleAgePq,
        encryptForRecipientApi: mockPqApi,
      });
      expect(pqResult.recipientEncryptionMode).toBe('age-pq');
      expect(pqResult.isPostQuantum).toBe(true);

      const pqDrop = makeDrop({
        envelopeVersion: 3,
        ...pqResult,
      });
      const pqWire = await buildEncryptedWirePayload(pqDrop);
      const pqHeader = buildEnvelopeV3Header({
        drop: pqDrop,
        totalEncryptedBytes: pqWire.encryptedBytes.byteLength,
        sha256: pqWire.sha256,
      });
      expect(pqHeader.recipientEncryption).toEqual({
        mode: 'age-pq',
        recipient: sampleAgePq,
        isPostQuantum: true,
        extension: '.age',
      });

      // 4. openpgp (legacy via IPC bridge) + detached OpenPGP signature
      const armoredGpg = '-----BEGIN PGP MESSAGE-----\nARMORED\n-----END PGP MESSAGE-----';
      const mockPgpApi = vi.fn().mockResolvedValueOnce({
        mode: 'openpgp',
        ciphertextBase64: utf8ToBase64(armoredGpg),
        armoredText: armoredGpg,
        isPostQuantum: false,
        extension: '.gpg',
      });
      const pgpResult = await prepareRecipientEncryption({
        isFile: false,
        text: 'legacy pgp secret',
        mode: 'openpgp',
        recipient: '60F4A2597C4CA693',
        encryptForRecipientApi: mockPgpApi,
      });
      const pgpSig = '-----BEGIN PGP SIGNATURE-----\nDETACHED\n-----END PGP SIGNATURE-----';
      const pgpDrop = makeDrop({
        envelopeVersion: 3,
        ...pgpResult,
        gpgEncrypt: true,
        gpgSign: true,
        signatureAlgorithm: 'openpgp',
        signature: pgpSig,
        senderSignature: { algorithm: 'openpgp', signature: pgpSig, signedAt: 12345 },
      });
      const pgpWire = await buildEncryptedWirePayload(pgpDrop);
      expect(pgpWire.plaintextSha256).toBeUndefined();
      const decryptedPgp = new TextDecoder().decode(
        await decryptAesGcm(pgpWire.encryptedBytes, pgpDrop.aesKeyHex!)
      );
      expect(decryptedPgp).toBe(armoredGpg);

      const pgpHeader = buildEnvelopeV3Header({
        drop: pgpDrop,
        totalEncryptedBytes: pgpWire.encryptedBytes.byteLength,
        sha256: pgpWire.sha256,
      });
      expect(pgpHeader.recipientEncryption.mode).toBe('openpgp');
      expect(pgpHeader.senderSignature).toMatchObject({ algorithm: 'openpgp', signature: pgpSig });
      expect(pgpHeader.isGpgEncrypted).toBe(true);
      expect(pgpHeader.isGpgSigned).toBe(true);
    });

    it('parses Envelope v3 headers and falls back cleanly for legacy v2 headers', () => {
      const v3Raw = {
        type: 'header',
        envelopeVersion: 3,
        name: 'secret.txt',
        size: 12,
        isFile: true,
        totalEncryptedBytes: 40,
        sha256: 'deadbeef',
        isAesEncrypted: true,
        memorySafety: { ramOnlySender: true, zeroizedAfterSend: true },
        integrity: {
          algorithm: 'sha256',
          ciphertextDigest: 'deadbeef',
          plaintextDigest: 'cafebabe',
          aead: 'aes-256-gcm',
        },
        recipientEncryption: { mode: 'none', isPostQuantum: false },
        senderSignature: { algorithm: 'none' },
      };

      const parsedV3 = parseEnvelopeHeader(v3Raw);
      expect(parsedV3.envelopeVersion).toBe(3);
      expect(parsedV3.isLegacyV2).toBe(false);
      expect(parsedV3.header.integrity.plaintextDigest).toBe('cafebabe');

      const v2Raw = {
        type: 'header',
        name: 'old.txt',
        size: 8,
        isFile: false,
        isGpgSigned: true,
        isGpgEncrypted: true,
        signature: 'SIG_V2',
        isAesEncrypted: true,
        totalEncryptedBytes: 36,
        sha256: 'abcd1234',
      };

      const parsedV2 = parseEnvelopeHeader(v2Raw);
      expect(parsedV2.envelopeVersion).toBe(2);
      expect(parsedV2.isLegacyV2).toBe(true);
      expect(parsedV2.header.recipientEncryption.mode).toBe('openpgp');
      expect(parsedV2.header.senderSignature.algorithm).toBe('openpgp');
      expect(parsedV2.header.senderSignature.signature).toBe('SIG_V2');
    });

    it('detects tampered ciphertext and plaintext digest mismatches', async () => {
      const drop = makeDrop({ text: 'integrity-checked payload', envelopeVersion: 3 });
      const { encryptedBytes, sha256, plaintextSha256 } = await buildEncryptedWirePayload(drop);

      const tampered = new Uint8Array(encryptedBytes);
      tampered[tampered.length - 1] ^= 0x01;
      expect(await sha256Hex(tampered)).not.toBe(sha256);
      await expect(decryptAesGcm(tampered, drop.aesKeyHex!)).rejects.toThrow();

      // Plaintext digest mismatch detection
      const alteredPlaintextDigest = await sha256Hex(new TextEncoder().encode('wrong payload'));
      expect(alteredPlaintextDigest).not.toBe(plaintextSha256);
    });
  });
});
