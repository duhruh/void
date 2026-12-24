import * as crypto from 'crypto';
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { CryptoProviderError } from '../errors';
import type {
  AccessContext,
  CryptoHealthReport,
  CryptoProvider,
  IdentityRef,
  RecipientInfo,
} from '../types';
import {
  AI_INDEX_FILENAME,
  AI_INDEX_SCHEMA_VERSION,
  SemanticIndexManager,
  buildNonSecretEmbeddingText,
  cosineSimilarity,
  type NonSecretIndexEntry,
  type SemanticIndexProgressEvent,
} from './semanticIndexManager';

interface AeadMockProviderOptions {
  key?: Buffer;
  identityId?: string;
}

function createAeadMockCryptoProvider(options: AeadMockProviderOptions = {}) {
  const key = options.key ?? crypto.randomBytes(32);
  const identityId = options.identityId ?? 'test-identity-1';
  const capturedEncryptPlaintexts: Uint8Array[] = [];
  const capturedDecryptPlaintexts: Uint8Array[] = [];

  const encrypt = vi.fn(
    async (plaintext: Uint8Array, recipients: RecipientInfo[]): Promise<Uint8Array> => {
      if (!recipients.length) {
        throw new CryptoProviderError('No recipients.');
      }
      capturedEncryptPlaintexts.push(plaintext);
      const iv = crypto.randomBytes(12);
      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
      const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
      const tag = cipher.getAuthTag();
      const header = Buffer.from('VOID-MOCK-AGE-V1:', 'utf8');
      return new Uint8Array(Buffer.concat([header, iv, tag, ct]));
    }
  );

  const decrypt = vi.fn(
    async (
      ciphertext: Uint8Array,
      identity: IdentityRef,
      _ctx: AccessContext
    ): Promise<Uint8Array> => {
      if (identity.id !== identityId) {
        throw new CryptoProviderError('Unauthorized identity.');
      }
      const buf = Buffer.from(ciphertext.buffer, ciphertext.byteOffset, ciphertext.byteLength);
      const header = Buffer.from('VOID-MOCK-AGE-V1:', 'utf8');
      if (buf.length < header.length + 12 + 16 || !buf.subarray(0, header.length).equals(header)) {
        throw new CryptoProviderError('Corrupt ciphertext.');
      }
      const offset = header.length;
      const iv = buf.subarray(offset, offset + 12);
      const tag = buf.subarray(offset + 12, offset + 28);
      const ct = buf.subarray(offset + 28);
      try {
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(tag);
        const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
        const out = new Uint8Array(pt);
        capturedDecryptPlaintexts.push(out);
        return out;
      } catch (err) {
        throw new CryptoProviderError('Decryption authentication failed.', err);
      }
    }
  );

  const provider: CryptoProvider = {
    kind: 'age',
    supportsPQ: true,
    encrypt,
    decrypt,
    listIdentities: vi.fn(async (): Promise<IdentityRef[]> => [
      { id: identityId, label: 'Test Key', provider: 'age' },
    ]),
    healthCheck: vi.fn(async (): Promise<CryptoHealthReport> => ({
      provider: 'age',
      available: true,
      supportsPQ: true,
      checks: [],
    })),
  };

  return {
    provider,
    key,
    identityId,
    encrypt,
    decrypt,
    capturedEncryptPlaintexts,
    capturedDecryptPlaintexts,
  };
}

const TEST_RECIPIENTS: RecipientInfo[] = [
  {
    id: 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p',
    kind: 'age',
  },
];

describe('SemanticIndexManager', () => {
  let tempDir: string;

  beforeEach(async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-semantic-index-test-'));
  });

  afterEach(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
  });

  describe('buildNonSecretEmbeddingText', () => {
    it('includes path, type, title, tags, URL hostnames, and metadata key names only', () => {
      const text = buildNonSecretEmbeddingText({
        path: 'work/cloud/aws-prod',
        type: 'api_credential',
        title: 'AWS Production Console',
        tags: ['cloud', 'infra', 'prod'],
        metadata: {
          url: 'https://admin:SuperSecretPass@console.aws.amazon.com:8443/iam?token=secret123&session=xyz#frag',
          api_endpoint: 'api.internal.example.com',
          username: 'alice@example.com',
          account_id: '123456789012',
          custom_api_key: 'sk-proj-abcdefghijklmnopqrstuvwxyz123456',
        },
        secret: 'UltraSecretPassword!999',
        totpUri: 'otpauth://totp/AWS:alice?secret=JBSWY3DPEHPK3PXP&issuer=AWS',
        body: 'RAW RECOVERY CODES: alpha-beta-gamma-delta secret body text',
      });

      // Must include safe non-secret metadata
      expect(text).toContain('work/cloud/aws-prod');
      expect(text).toContain('api_credential');
      expect(text).toContain('AWS Production Console');
      expect(text).toContain('cloud');
      expect(text).toContain('infra');
      expect(text).toContain('prod');
      expect(text).toContain('console.aws.amazon.com');
      expect(text).toContain('api.internal.example.com');
      expect(text).toContain('username');
      expect(text).toContain('account_id');
      expect(text).toContain('custom_api_key');

      // Must strictly exclude secrets, URL userinfo/path/port/query/fragment, non-URL values, TOTP, body
      expect(text).not.toContain('admin');
      expect(text).not.toContain('SuperSecretPass');
      expect(text).not.toContain('8443');
      expect(text).not.toContain('/iam');
      expect(text).not.toContain('secret123');
      expect(text).not.toContain('session=xyz');
      expect(text).not.toContain('#frag');
      expect(text).not.toContain('alice@example.com');
      expect(text).not.toContain('123456789012');
      expect(text).not.toContain('sk-proj-');
      expect(text).not.toContain('UltraSecretPassword!999');
      expect(text).not.toContain('otpauth://');
      expect(text).not.toContain('JBSWY3DPEHPK3PXP');
      expect(text).not.toContain('RAW RECOVERY CODES');
      expect(text).not.toContain('alpha-beta-gamma-delta');
    });

    it('strips AGE-SECRET-KEY-, PEM blocks, otpauth URIs, API keys, and inline passwords from title/tags/path', () => {
      const fakeAgeKey = 'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ';
      const fakePem = [
        '-----BEGIN OPENSSH PRIVATE KEY-----',
        'b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB',
        '-----END OPENSSH PRIVATE KEY-----',
      ].join('\n');
      const fakeGithub = 'ghp_1234567890abcdefghij1234567890';
      const fakeAws = 'AKIAIOSFODNN7EXAMPLE';
      const fakeOtp = 'otpauth://totp/GitHub:user?secret=ABCDEFGHIJKLMNOP';

      const text = buildNonSecretEmbeddingText({
        path: `personal/keys/${fakeAgeKey}`,
        title: `SSH backup ${fakePem} ${fakeOtp} password=myHunter2Password ${fakeGithub}`,
        tags: ['ssh', fakeAws, 'secret=topsecret'],
        metadata: {
          otp_url: fakeOtp,
          login_url: `https://user:${fakeAgeKey}@vault.example.com?api_key=${fakeGithub}#${fakeAws}`,
        },
        secret: 'RepeatedInTitleSecret!',
        body: 'Should never appear anywhere',
      });

      expect(text).toContain('personal/keys');
      expect(text).toContain('SSH backup');
      expect(text).toContain('vault.example.com');
      expect(text).toContain('ssh');
      expect(text).not.toContain('AGE-SECRET-KEY-');
      expect(text).not.toContain('BEGIN OPENSSH PRIVATE KEY');
      expect(text).not.toContain('b3BlbnNzaC1rZXktdjE');
      expect(text).not.toContain('otpauth://');
      expect(text).not.toContain('ABCDEFGHIJKLMNOP');
      expect(text).not.toContain('myHunter2Password');
      expect(text).not.toContain(fakeGithub);
      expect(text).not.toContain(fakeAws);
      expect(text).not.toContain('topsecret');
      expect(text).not.toContain('Should never appear anywhere');
    });

    it('scrubs entry.secret even when accidentally repeated inside title or tags', () => {
      const text = buildNonSecretEmbeddingText({
        path: 'finance/bank',
        title: 'Bank login MyExactPw42!',
        tags: ['banking', 'MyExactPw42!'],
        secret: 'MyExactPw42!',
      });

      expect(text).toContain('Bank login');
      expect(text).toContain('banking');
      expect(text).not.toContain('MyExactPw42!');
    });
  });

  describe('cosineSimilarity', () => {
    it('computes accurate cosine similarity and safely handles edge cases', () => {
      expect(cosineSimilarity([1, 0, 0], [1, 0, 0])).toBeCloseTo(1, 6);
      expect(cosineSimilarity([1, 0, 0], [0, 1, 0])).toBeCloseTo(0, 6);
      expect(cosineSimilarity([1, 0, 0], [-1, 0, 0])).toBeCloseTo(-1, 6);
      expect(cosineSimilarity([1, 2, 3], [2, 4, 6])).toBeCloseTo(1, 6);

      // Edge cases: zero vectors, length mismatch, empty, NaN/Infinity
      expect(cosineSimilarity([0, 0, 0], [1, 2, 3])).toBe(0);
      expect(cosineSimilarity([1, 2, 3], [0, 0, 0])).toBe(0);
      expect(cosineSimilarity([1, 2], [1, 2, 3])).toBe(0);
      expect(cosineSimilarity([], [])).toBe(0);
      expect(cosineSimilarity([NaN, 1], [1, 1])).toBe(0);
      expect(cosineSimilarity([Infinity, 1], [1, 1])).toBe(0);
    });
  });

  describe('encryption, zero plaintext disk invariant, and round-trip', () => {
    it('writes only encrypted ai-index.age with zero plaintext files and zeroes plaintext buffers', async () => {
      const mock = createAeadMockCryptoProvider();
      const indexPath = path.join(tempDir, AI_INDEX_FILENAME);

      const manager = new SemanticIndexManager({
        getCryptoProvider: () => mock.provider,
        getIndexFilePath: () => indexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });

      await manager.load('vault-1');
      expect(manager.getStatus('vault-1').entryCount).toBe(0);

      await manager.upsert('entry-github', 'path: work/github\nhosts: github.com', [1, 0, 0]);
      await manager.upsert('entry-aws', 'path: work/aws\nhosts: aws.amazon.com', [0.8, 0.6, 0]);
      await manager.upsert('entry-bank', 'path: personal/bank\nhosts: bank.example.com', [0, 0, 1]);
      await manager.persistEncrypted();

      // Strictly ONLY ai-index.age may exist on disk — zero .json, .sqlite, .bin, or .tmp files.
      const files = await fs.readdir(tempDir);
      expect(files).toEqual([AI_INDEX_FILENAME]);

      const rawDiskBytes = await fs.readFile(indexPath);
      const rawDiskText = rawDiskBytes.toString('utf8');
      expect(rawDiskText).not.toContain('entry-github');
      expect(rawDiskText).not.toContain('github.com');
      expect(rawDiskText).not.toContain('aws.amazon.com');

      // Plaintext serialization buffer MUST be zeroed immediately after encrypt.
      expect(mock.capturedEncryptPlaintexts.length).toBe(1);
      expect(mock.capturedEncryptPlaintexts[0].every((b) => b === 0)).toBe(true);

      // Load in a brand-new manager instance and verify exact round-trip + plaintext decrypt buffer zeroing.
      const reloaded = new SemanticIndexManager({
        getCryptoProvider: () => mock.provider,
        getIndexFilePath: () => indexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });

      await reloaded.load('vault-1');
      expect(reloaded.getStatus('vault-1').entryCount).toBe(3);
      expect(mock.capturedDecryptPlaintexts.length).toBe(1);
      expect(mock.capturedDecryptPlaintexts[0].every((b) => b === 0)).toBe(true);

      const hits = await reloaded.search([1, 0, 0], 2);
      expect(hits).toHaveLength(2);
      expect(hits[0].entryId).toBe('entry-github');
      expect(hits[0].score).toBeCloseTo(1, 6);
      expect(hits[1].entryId).toBe('entry-aws');
      expect(hits[1].score).toBeCloseTo(0.8, 6);
    });

    it('throws on corrupt or unauthorized ai-index.age without writing plaintext', async () => {
      const mock = createAeadMockCryptoProvider();
      const indexPath = path.join(tempDir, AI_INDEX_FILENAME);
      await fs.writeFile(indexPath, Buffer.from('NOT-VALID-AGE-CIPHERTEXT'));

      const manager = new SemanticIndexManager({
        getCryptoProvider: () => mock.provider,
        getIndexFilePath: () => indexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });

      await expect(manager.load('vault-1')).rejects.toThrow(CryptoProviderError);
      expect(await fs.readdir(tempDir)).toEqual([AI_INDEX_FILENAME]);

      // Wrong identity test
      const wrongIndexPath = path.join(tempDir, 'sub', AI_INDEX_FILENAME);
      const good = createAeadMockCryptoProvider({ identityId: 'key-a' });
      const wrong = createAeadMockCryptoProvider({ key: good.key, identityId: 'key-b' });
      const writer = new SemanticIndexManager({
        getCryptoProvider: () => good.provider,
        getIndexFilePath: () => wrongIndexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });
      await writer.load('vault-1');
      await writer.upsert('e1', 'safe', [1, 2, 3]);
      await writer.persistEncrypted();

      const unauthorized = new SemanticIndexManager({
        getCryptoProvider: () => good.provider,
        getIndexFilePath: () => wrongIndexPath,
        getRecipients: () => TEST_RECIPIENTS,
        getIdentities: () => [{ id: 'key-b', label: 'Wrong Key', provider: 'age' }],
      });
      await expect(unauthorized.load('vault-1')).rejects.toThrow(CryptoProviderError);
      expect(await fs.readdir(path.dirname(wrongIndexPath))).toEqual([AI_INDEX_FILENAME]);

      // Wrong decryption key (AEAD auth failure)
      const wrongKeyProvider = createAeadMockCryptoProvider({ identityId: 'key-a' });
      const badKeyManager = new SemanticIndexManager({
        getCryptoProvider: () => wrongKeyProvider.provider,
        getIndexFilePath: () => wrongIndexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });
      await expect(badKeyManager.load('vault-1')).rejects.toThrow(CryptoProviderError);
      expect(await fs.readdir(path.dirname(wrongIndexPath))).toEqual([AI_INDEX_FILENAME]);
      void wrong;
    });

    it('rejects unsupported schema versions and malformed JSON inside encrypted payload', async () => {
      const mock = createAeadMockCryptoProvider();
      const indexPath = path.join(tempDir, AI_INDEX_FILENAME);

      const badPayload = Buffer.from(
        JSON.stringify({ version: AI_INDEX_SCHEMA_VERSION + 99, entries: [] }),
        'utf8'
      );
      await fs.writeFile(indexPath, await mock.provider.encrypt(badPayload, TEST_RECIPIENTS));

      const manager = new SemanticIndexManager({
        getCryptoProvider: () => mock.provider,
        getIndexFilePath: () => indexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });
      await expect(manager.load('vault-1')).rejects.toThrow(/schema version/i);
    });
  });

  describe('upsert, remove, search, and purge', () => {
    it('supports incremental upsert, secret stripping in summaries, remove, and safe search', async () => {
      const mock = createAeadMockCryptoProvider();
      const indexPath = path.join(tempDir, AI_INDEX_FILENAME);

      const manager = new SemanticIndexManager({
        getCryptoProvider: () => mock.provider,
        getIndexFilePath: () => indexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });

      await manager.load('vault-1');
      await manager.upsert(
        'e1',
        'github AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ otpauth://totp/x?secret=ABC',
        [1, 0]
      );
      await manager.upsert('e2', 'gitlab', [0, 1]);
      await manager.upsert('e3-mismatched-dim', 'different model dim', [1, 0, 0]);

      // Reject empty / non-finite vectors
      await expect(manager.upsert('bad', 'x', [])).rejects.toThrow();
      await expect(manager.upsert('bad', 'x', [NaN, 1])).rejects.toThrow();

      // Search handles zero vector, negative topK, and skips mismatched dimensions
      expect(await manager.search([0, 0], 5)).toEqual([]);
      expect(await manager.search([1, 0], 0)).toEqual([]);
      expect(await manager.search([1, 0], 5)).toEqual([
        { entryId: 'e1', score: 1 },
        { entryId: 'e2', score: 0 },
      ]);

      // Verify summary persisted in encrypted payload contains zero Tier-0 markers
      await manager.persistEncrypted();
      const encrypted = await fs.readFile(indexPath);
      const decrypted = await mock.provider.decrypt(
        encrypted,
        { id: mock.identityId, label: 'Test', provider: 'age' },
        {}
      );
      const parsed = JSON.parse(Buffer.from(decrypted).toString('utf8')) as {
        entries: Array<{ entryId: string; summary: string }>;
      };
      const e1Summary = parsed.entries.find((e) => e.entryId === 'e1')?.summary ?? '';
      expect(e1Summary).toContain('github');
      expect(e1Summary).not.toContain('AGE-SECRET-KEY-');
      expect(e1Summary).not.toContain('otpauth://');

      // Incremental remove
      await manager.remove('e1');
      expect(manager.getStatus('vault-1').entryCount).toBe(2);
      expect(await manager.search([1, 0], 5)).toEqual([{ entryId: 'e2', score: 0 }]);
    });

    it('zeroes all in-RAM Float64Array vectors and clears state on purge()', async () => {
      const mock = createAeadMockCryptoProvider();
      const indexPath = path.join(tempDir, AI_INDEX_FILENAME);

      const manager = new SemanticIndexManager({
        getCryptoProvider: () => mock.provider,
        getIndexFilePath: () => indexPath,
        getRecipients: () => TEST_RECIPIENTS,
      });

      await manager.load('vault-1');
      await manager.upsert('e1', 'alpha', [0.25, 0.5, 0.75]);
      await manager.upsert('e2', 'beta', [0.1, 0.9, 0.2]);

      // Capture direct references to internal Float64Array buffers to prove zeroization.
      const internalMap = (
        manager as unknown as {
          vaultIndexes: Map<string, { entries: Map<string, { vector: Float64Array }> }>;
        }
      ).vaultIndexes;
      const vec1 = internalMap.get('vault-1')!.entries.get('e1')!.vector;
      const vec2 = internalMap.get('vault-1')!.entries.get('e2')!.vector;
      expect(vec1[0]).toBeCloseTo(0.25);
      expect(vec2[1]).toBeCloseTo(0.9);

      manager.purge();

      expect(Array.from(vec1)).toEqual([0, 0, 0]);
      expect(Array.from(vec2)).toEqual([0, 0, 0]);
      expect(manager.getStatus()).toEqual({
        loadedVaultIds: [],
        entryCount: 0,
        lastUpdated: null,
        encryptedFilePath: null,
      });
      expect(await manager.search([0.25, 0.5, 0.75], 5)).toEqual([]);
    });
  });

  describe('rebuildForVault', () => {
    it('emits indexing/encrypting/done progress events and strips secrets before embedding', async () => {
      const mock = createAeadMockCryptoProvider();
      const indexPath = path.join(tempDir, AI_INDEX_FILENAME);
      const events: SemanticIndexProgressEvent[] = [];
      const embeddedTexts: string[] = [];

      const manager = new SemanticIndexManager({
        getCryptoProvider: () => mock.provider,
        getIndexFilePath: () => indexPath,
        getRecipients: () => TEST_RECIPIENTS,
        rebuildBatchSize: 2,
        onProgress: (ev) => events.push(ev),
      });

      const entries: NonSecretIndexEntry[] = [
        {
          id: 'id-1',
          path: 'work/github',
          type: 'login',
          tags: ['git'],
          metadata: { url: 'https://user:pw@github.com/org?token=secret' },
          secret: 'SuperPw1!',
          body: 'raw body 1',
        },
        { id: 'id-2', path: 'work/jira', type: 'login', tags: ['tickets'] },
        { id: 'id-3', path: 'personal/email', type: 'login', tags: ['mail'] },
      ];

      await manager.rebuildForVault('vault-1', entries, async (texts) => {
        embeddedTexts.push(...texts);
        return texts.map((t) =>
          t.includes('github') ? [1, 0, 0] : t.includes('jira') ? [0, 1, 0] : [0, 0, 1]
        );
      });

      // Verify secret never reached embedFn
      expect(embeddedTexts).toHaveLength(3);
      expect(embeddedTexts[0]).toContain('github.com');
      expect(embeddedTexts[0]).not.toContain('SuperPw1!');
      expect(embeddedTexts[0]).not.toContain('user:pw');
      expect(embeddedTexts[0]).not.toContain('token=secret');
      expect(embeddedTexts[0]).not.toContain('raw body 1');

      // Verify ordered phases
      expect(events).toEqual([
        { vaultId: 'vault-1', completed: 0, total: 3, phase: 'indexing' },
        { vaultId: 'vault-1', completed: 2, total: 3, phase: 'indexing' },
        { vaultId: 'vault-1', completed: 3, total: 3, phase: 'indexing' },
        { vaultId: 'vault-1', completed: 3, total: 3, phase: 'encrypting' },
        { vaultId: 'vault-1', completed: 3, total: 3, phase: 'done' },
      ]);

      // Verify ONLY ai-index.age written
      expect(await fs.readdir(tempDir)).toEqual([AI_INDEX_FILENAME]);
      expect(manager.getStatus('vault-1').entryCount).toBe(3);

      // Verify failed rebuild preserves previous index state
      await expect(
        manager.rebuildForVault('vault-1', entries, async () => {
          throw new Error('embed runtime crashed');
        })
      ).rejects.toThrow('embed runtime crashed');

      expect(manager.getStatus('vault-1').entryCount).toBe(3);
      expect((await manager.search([1, 0, 0], 1))[0].entryId).toBe('id-1');
    });
  });
});
