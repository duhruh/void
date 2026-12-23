import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VoidDropRamStore, stripDropSecrets, zeroizeBuffer, type SafeStorageLike } from './voidDropStore';
import type { VoidDropRecord } from './config';

function makeMockSafeStorage(available = true): SafeStorageLike {
  return {
    isEncryptionAvailable: () => available,
    encryptString: (plainText: string) =>
      Buffer.from(Buffer.from(plainText, 'utf-8').toString('base64').split('').reverse().join(''), 'utf-8'),
    decryptString: (encrypted: Buffer) =>
      Buffer.from(encrypted.toString('utf-8').split('').reverse().join(''), 'base64').toString('utf-8'),
  };
}

function makeDrop(overrides: Partial<VoidDropRecord> = {}): VoidDropRecord {
  const now = Date.now();
  return {
    sessionId: 'sess-1234',
    name: 'secret.txt',
    isFile: true,
    size: 16,
    created: now,
    expiresAt: now + 3600000,
    url: 'https://duhruh.me/void/drop.html#host.sess-1234.deadbeef',
    status: 'pending',
    filePath: '/tmp/secret.txt',
    fileToken: 'opaque-token-123',
    text: 'super-secret-plaintext',
    gpgSign: true,
    gpgEncrypt: true,
    recipientKeyId: 'KEY12345',
    aesKeyHex: 'ab'.repeat(32),
    signature: '-----BEGIN PGP SIGNATURE-----\nSIG\n-----END PGP SIGNATURE-----',
    preparedGpgPayload: '-----BEGIN PGP MESSAGE-----\nENC\n-----END PGP MESSAGE-----',
    envelopeVersion: 3,
    recipientEncryptionMode: 'age-pq',
    recipientAddress: 'age1pq1qqqqqqqqqqqq',
    preparedEncryptedPayload: 'AGE_CIPHERTEXT_BASE64',
    signatureAlgorithm: 'openpgp',
    senderSignature: {
      algorithm: 'openpgp',
      signature: '-----BEGIN PGP SIGNATURE-----\nSIG\n-----END PGP SIGNATURE-----',
      signedAt: now,
    },
    maxAccess: 1,
    accessCount: 0,
    ...overrides,
  };
}

describe('voidDropStore', () => {
  let store: VoidDropRamStore;

  beforeEach(() => {
    store = new VoidDropRamStore();
  });

  it('zeroizeBuffer overwrites bytes in place with zeroes', () => {
    const buf = Buffer.from('top-secret-bytes');
    zeroizeBuffer(buf);
    expect(buf.every((b) => b === 0)).toBe(true);
  });

  it('stripDropSecrets removes all secret fields and keeps only non-sensitive metadata', () => {
    const drop = makeDrop({
      consumedAt: 123456,
      lastError: 'none',
      remoteCleaned: true,
    });
    const meta = stripDropSecrets(drop);

    expect(meta).toEqual({
      sessionId: drop.sessionId,
      name: drop.name,
      isFile: true,
      size: 16,
      created: drop.created,
      expiresAt: drop.expiresAt,
      status: 'pending',
      gpgSign: true,
      gpgEncrypt: true,
      recipientKeyId: 'KEY12345',
      envelopeVersion: 3,
      recipientEncryptionMode: 'age-pq',
      signatureAlgorithm: 'openpgp',
      maxAccess: 1,
      accessCount: 0,
      consumedAt: 123456,
      lastError: 'none',
      remoteCleaned: true,
    });

    for (const field of [
      'text',
      'aesKeyHex',
      'url',
      'preparedGpgPayload',
      'preparedEncryptedPayload',
      'signature',
      'senderSignature',
      'filePath',
      'fileToken',
    ]) {
      expect(meta).not.toHaveProperty(field);
    }
  });

  it('stores drops and binary buffers in RAM, supports list/get/update, and returns clones', () => {
    const drop = makeDrop();
    const rawBytes = Buffer.from('binary-payload-data');
    const stored = store.upsert(drop, rawBytes.toString('base64'));

    // Mutating original or returned objects must not mutate store state
    drop.text = 'mutated-caller';
    stored.name = 'mutated-returned';

    const fetched = store.get(drop.sessionId);
    expect(fetched?.text).toBe('super-secret-plaintext');
    expect(fetched?.name).toBe('secret.txt');
    expect(store.list()).toHaveLength(1);

    const internalBuf = store.getFileBytes(drop.sessionId);
    expect(internalBuf?.toString('utf-8')).toBe('binary-payload-data');

    const updated = store.update(drop.sessionId, { status: 'connecting', lastError: 'retrying' });
    expect(updated?.status).toBe('connecting');
    expect(updated?.lastError).toBe('retrying');
    expect(updated?.text).toBe('super-secret-plaintext');
  });

  it('zeroizes binary buffer when replaced by upsert', () => {
    const drop = makeDrop();
    store.upsert(drop, Buffer.from('first-secret').toString('base64'));
    const firstBuf = store.getFileBytes(drop.sessionId)!;

    store.upsert(drop, Buffer.from('second-secret').toString('base64'));
    expect(firstBuf.every((b) => b === 0)).toBe(true);
    expect(store.getFileBytes(drop.sessionId)?.toString('utf-8')).toBe('second-secret');
  });

  it('zeroizes buffer and clears all string secrets on consume (single access)', () => {
    const drop = makeDrop({ maxAccess: 1 });
    store.upsert(drop, Buffer.from('one-time-file').toString('base64'));
    const buf = store.getFileBytes(drop.sessionId)!;

    const result = store.consume(drop.sessionId);
    expect(result).toBeDefined();
    expect(result?.consumed).toBe(true);
    expect(result?.accessCount).toBe(1);
    expect(result?.maxAccess).toBe(1);
    expect(result?.record.status).toBe('consumed');
    expect(result?.record.consumedAt).toBeDefined();

    // Buffer explicitly overwritten with zeroes and reference dropped
    expect(buf.every((b) => b === 0)).toBe(true);
    expect(store.getFileBytes(drop.sessionId)).toBeUndefined();

    // String secrets cleared
    expect(result?.record.text).toBeUndefined();
    expect(result?.record.aesKeyHex).toBeUndefined();
    expect(result?.record.url).toBeUndefined();
    expect(result?.record.preparedGpgPayload).toBeUndefined();
    expect(result?.record.preparedEncryptedPayload).toBeUndefined();
    expect(result?.record.signature).toBeUndefined();
    expect(result?.record.senderSignature).toBeUndefined();
    expect(result?.record.filePath).toBeUndefined();
    expect(result?.record.fileToken).toBeUndefined();
  });

  it('preserves payload until maxAccess is reached, then zeroizes on final consume', () => {
    const drop = makeDrop({ maxAccess: 2 });
    store.upsert(drop, Buffer.from('two-time-file').toString('base64'));
    const buf = store.getFileBytes(drop.sessionId)!;

    const first = store.consume(drop.sessionId);
    expect(first?.consumed).toBe(false);
    expect(first?.accessCount).toBe(1);
    expect(first?.record.text).toBe('super-secret-plaintext');
    expect(buf.every((b) => b === 0)).toBe(false);

    const second = store.consume(drop.sessionId);
    expect(second?.consumed).toBe(true);
    expect(second?.accessCount).toBe(2);
    expect(second?.record.text).toBeUndefined();
    expect(second?.record.aesKeyHex).toBeUndefined();
    expect(second?.record.url).toBeUndefined();
    expect(buf.every((b) => b === 0)).toBe(true);
    expect(store.getFileBytes(drop.sessionId)).toBeUndefined();
  });

  it('zeroizes secrets when update sets status to consumed', () => {
    const drop = makeDrop();
    store.upsert(drop, Buffer.from('manual-consume').toString('base64'));
    const buf = store.getFileBytes(drop.sessionId)!;

    const updated = store.update(drop.sessionId, { status: 'consumed' });
    expect(updated?.text).toBeUndefined();
    expect(updated?.aesKeyHex).toBeUndefined();
    expect(updated?.url).toBeUndefined();
    expect(updated?.preparedGpgPayload).toBeUndefined();
    expect(updated?.signature).toBeUndefined();
    expect(updated?.filePath).toBeUndefined();
    expect(buf.every((b) => b === 0)).toBe(true);
  });

  it('zeroizes buffer and removes entry on remove()', () => {
    const drop = makeDrop();
    store.upsert(drop, Buffer.from('remove-me').toString('base64'));
    const buf = store.getFileBytes(drop.sessionId)!;

    expect(store.remove(drop.sessionId)).toBe(true);
    expect(store.remove(drop.sessionId)).toBe(false);
    expect(buf.every((b) => b === 0)).toBe(true);
    expect(store.get(drop.sessionId)).toBeUndefined();
    expect(store.list()).toHaveLength(0);
  });

  it('zeroizes and purges only expired entries on purgeExpired()', () => {
    const now = 1_000_000;
    const expired = makeDrop({ sessionId: 'expired-1', expiresAt: now - 1 });
    const active = makeDrop({ sessionId: 'active-1', expiresAt: now + 60_000 });

    store.upsert(expired, Buffer.from('expired-secret').toString('base64'));
    store.upsert(active, Buffer.from('active-secret').toString('base64'));
    const expiredBuf = store.getFileBytes('expired-1')!;
    const activeBuf = store.getFileBytes('active-1')!;

    const purged = store.purgeExpired(now);
    expect(purged).toEqual(['expired-1']);
    expect(expiredBuf.every((b) => b === 0)).toBe(true);
    expect(store.get('expired-1')).toBeUndefined();

    expect(activeBuf.every((b) => b === 0)).toBe(false);
    expect(store.get('active-1')?.text).toBe('super-secret-plaintext');
  });

  it('zeroizes all buffers and empties store on clearAll()', () => {
    store.upsert(makeDrop({ sessionId: 's1' }), Buffer.from('secret-one').toString('base64'));
    store.upsert(makeDrop({ sessionId: 's2' }), Buffer.from('secret-two').toString('base64'));
    const b1 = store.getFileBytes('s1')!;
    const b2 = store.getFileBytes('s2')!;

    expect(store.clearAll()).toBe(2);
    expect(b1.every((b) => b === 0)).toBe(true);
    expect(b2.every((b) => b === 0)).toBe(true);
    expect(store.list()).toHaveLength(0);
  });

  describe('encrypted ephemeral persistence (void-drops.enc)', () => {
    let tmpDir: string;
    let encPath: string;

    beforeEach(() => {
      tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-drop-store-test-'));
      encPath = path.join(tmpDir, 'void-drops.enc');
    });

    afterEach(() => {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    });

    it('round-trips active text and file drops across restart without storing plaintext', () => {
      const safeStorage = makeMockSafeStorage(true);
      const now = Date.now();
      const textDrop = makeDrop({
        sessionId: 'text-restart',
        name: 'API Token',
        isFile: false,
        text: 'sk-live-super-secret',
        expiresAt: now + 60_000,
      });
      const fileDrop = makeDrop({
        sessionId: 'file-restart',
        name: 'cert.pem',
        isFile: true,
        text: undefined,
        expiresAt: now + 60_000,
      });
      const fileBytes = Buffer.from('-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----');

      const writer = new VoidDropRamStore({
        persistenceFilePath: encPath,
        safeStorage,
        strictRamOnly: false,
      });
      writer.upsert(textDrop);
      writer.upsert(fileDrop, fileBytes.toString('base64'));
      expect(fs.existsSync(encPath)).toBe(true);

      const rawOnDisk = fs.readFileSync(encPath, 'utf-8');
      expect(rawOnDisk).not.toContain('sk-live-super-secret');
      expect(rawOnDisk).not.toContain(textDrop.aesKeyHex!);
      expect(rawOnDisk).not.toContain(textDrop.url!);
      expect(rawOnDisk).not.toContain('PRIVATE KEY');

      const parsedEnvelope = JSON.parse(rawOnDisk);
      expect(parsedEnvelope.v).toBe(1);
      expect(typeof parsedEnvelope.wrappedKey).toBe('string');
      expect(typeof parsedEnvelope.iv).toBe('string');
      expect(typeof parsedEnvelope.tag).toBe('string');
      expect(typeof parsedEnvelope.ciphertext).toBe('string');

      // Simulate idempotent shutdown (before-quit + will-quit): must keep void-drops.enc intact
      const internalBuf = writer.getFileBytes('file-restart')!;
      writer.shutdown();
      writer.shutdown();
      expect(internalBuf.every((b) => b === 0)).toBe(true);
      expect(writer.list()).toHaveLength(0);
      expect(fs.existsSync(encPath)).toBe(true);

      // Simulate fresh process restart
      const reader = new VoidDropRamStore({
        persistenceFilePath: encPath,
        safeStorage,
        strictRamOnly: false,
      });
      expect(reader.hydrateFromDisk(now)).toBe(2);
      expect(reader.get('text-restart')?.text).toBe('sk-live-super-secret');
      expect(reader.get('file-restart')?.name).toBe('cert.pem');
      expect(reader.getFileBytesBase64('file-restart')).toBe(fileBytes.toString('base64'));
    });

    it('drops expired entries during hydrateFromDisk and deletes file when none remain', () => {
      const safeStorage = makeMockSafeStorage(true);
      const now = Date.now();
      const writer = new VoidDropRamStore({
        persistenceFilePath: encPath,
        safeStorage,
        strictRamOnly: false,
      });
      writer.upsert(makeDrop({ sessionId: 'exp-only', expiresAt: now + 5000 }));
      expect(fs.existsSync(encPath)).toBe(true);

      const reader = new VoidDropRamStore({
        persistenceFilePath: encPath,
        safeStorage,
        strictRamOnly: false,
      });
      expect(reader.hydrateFromDisk(now + 10_000)).toBe(0);
      expect(reader.list()).toHaveLength(0);
      expect(fs.existsSync(encPath)).toBe(false);
    });

    it('deletes void-drops.enc when last drop is consumed/removed, cleared, or strictRamOnly enabled', () => {
      const safeStorage = makeMockSafeStorage(true);
      const s = new VoidDropRamStore({
        persistenceFilePath: encPath,
        safeStorage,
        strictRamOnly: false,
      });
      s.upsert(makeDrop({ sessionId: 'd1' }), Buffer.from('abc').toString('base64'));
      expect(fs.existsSync(encPath)).toBe(true);
      expect(s.getFileBytesBase64('d1')).toBe(Buffer.from('abc').toString('base64'));

      s.consume('d1');
      expect(s.getFileBytesBase64('d1')).toBeNull();
      expect(fs.existsSync(encPath)).toBe(false);

      s.upsert(makeDrop({ sessionId: 'd2' }));
      expect(fs.existsSync(encPath)).toBe(true);
      s.setStrictRamOnly(true);
      expect(fs.existsSync(encPath)).toBe(false);
      // Drop remains alive in RAM until shutdown/clearAll
      expect(s.get('d2')?.text).toBe('super-secret-plaintext');

      s.shutdown();
      expect(s.list()).toHaveLength(0);
      expect(fs.existsSync(encPath)).toBe(false);
    });

    it('falls back to RAM-only without writing plaintext when safeStorage is unavailable', () => {
      const unavailableStorage = makeMockSafeStorage(false);
      const s = new VoidDropRamStore({
        persistenceFilePath: encPath,
        safeStorage: unavailableStorage,
        strictRamOnly: false,
      });
      s.upsert(makeDrop({ sessionId: 'no-keychain' }));
      expect(s.get('no-keychain')?.text).toBe('super-secret-plaintext');
      expect(fs.existsSync(encPath)).toBe(false);
    });

    it('handles corrupt void-drops.enc gracefully without crashing startup', () => {
      const safeStorage = makeMockSafeStorage(true);
      fs.writeFileSync(encPath, '{"v":1,"bad":"envelope"}', 'utf-8');
      const s = new VoidDropRamStore({
        persistenceFilePath: encPath,
        safeStorage,
        strictRamOnly: false,
      });
      expect(s.hydrateFromDisk()).toBe(0);
      expect(fs.existsSync(encPath)).toBe(false);
    });
  });
});
