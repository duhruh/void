import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { EntryNotFoundError, PolicyViolationError } from '../core/errors';
import type {
  AccessContext,
  BrokerPolicy,
  CryptoProvider,
  IdentityRef,
  RecipientInfo,
  SyncResult,
  VaultEntry,
  VcsInitOptions,
  VcsStatus,
  VcsSyncAdapter,
} from '../core/types';
import { VoidNativeBackend } from './voidNativeBackend';
import {
  createDefaultDenyPolicy,
  createEmptyVoidNativeIndex,
  type VoidNativeIndex,
} from './voidNativeIndexMerge';

const AGE_MOCK_HEADER = Buffer.from('AGE-MOCK-ENVELOPE-V1\n', 'utf8');

/**
 * Reversible fake CryptoProvider simulating standard age ciphertext envelopes:
 * plaintext is XOR-masked with a fixed key byte and wrapped with a deterministic header
 * so disk scans prove ZERO plaintext leaks while verifying independent external decryption.
 */
function createMockAgeCryptoProvider(
  identities: IdentityRef[] = [
    {
      id: 'id-pq-1',
      label: 'Primary YubiKey PQ',
      provider: 'age',
      publicKey: 'age1pq1exampleprimary00000000000000000000000000000000000',
      isPostQuantum: true,
      isHardwareBacked: true,
    },
  ]
): CryptoProvider & { encryptCalls: number; decryptCalls: number } {
  const maskByte = 0x5a;
  const provider = {
    kind: 'age' as const,
    supportsPQ: true,
    encryptCalls: 0,
    decryptCalls: 0,
    async encrypt(plaintext: Uint8Array, _recipients: RecipientInfo[]): Promise<Uint8Array> {
      provider.encryptCalls += 1;
      const body = Buffer.allocUnsafe(plaintext.byteLength);
      for (let i = 0; i < plaintext.byteLength; i += 1) {
        body[i] = plaintext[i] ^ maskByte;
      }
      return Buffer.concat([AGE_MOCK_HEADER, body]);
    },
    async decrypt(
      ciphertext: Uint8Array,
      _identity: IdentityRef,
      _ctx: AccessContext
    ): Promise<Uint8Array> {
      provider.decryptCalls += 1;
      const buf = Buffer.from(ciphertext);
      if (!buf.subarray(0, AGE_MOCK_HEADER.byteLength).equals(AGE_MOCK_HEADER)) {
        throw new Error('Invalid mock age envelope');
      }
      const body = buf.subarray(AGE_MOCK_HEADER.byteLength);
      const out = Buffer.allocUnsafe(body.byteLength);
      for (let i = 0; i < body.byteLength; i += 1) {
        out[i] = body[i] ^ maskByte;
      }
      return out;
    },
    async listIdentities(): Promise<IdentityRef[]> {
      return identities;
    },
    async healthCheck() {
      return { provider: 'age' as const, available: true, supportsPQ: true, checks: [] };
    },
  };
  return provider;
}

function externalMockAgeDecrypt(ciphertext: Buffer): Buffer {
  expect(ciphertext.subarray(0, AGE_MOCK_HEADER.byteLength).equals(AGE_MOCK_HEADER)).toBe(true);
  const body = ciphertext.subarray(AGE_MOCK_HEADER.byteLength);
  const out = Buffer.allocUnsafe(body.byteLength);
  for (let i = 0; i < body.byteLength; i += 1) {
    out[i] = body[i] ^ 0x5a;
  }
  return out;
}

function createMockVcsAdapter(
  kind: 'jj' | 'git' = 'jj'
): VcsSyncAdapter & {
  commits: string[];
  initOptions: VcsInitOptions[];
  syncCalls: number;
} {
  const adapter = {
    kind,
    commits: [] as string[],
    initOptions: [] as VcsInitOptions[],
    syncCalls: 0,
    async detect(_repoPath: string): Promise<boolean> {
      return true;
    },
    async init(_repoPath: string, options?: VcsInitOptions): Promise<void> {
      adapter.initOptions.push(options ?? {});
    },
    async commit(_repoPath: string, message: string): Promise<void> {
      adapter.commits.push(message);
    },
    async sync(_repoPath: string): Promise<SyncResult> {
      adapter.syncCalls += 1;
      return { ok: true, kind, pulled: true, pushed: true };
    },
    async status(repoPath: string): Promise<VcsStatus> {
      return { kind, repoPath, clean: true, modifiedFiles: [], hasConflicts: false };
    },
  };
  return adapter;
}

async function readStreamToBuffer(stream: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

async function collectAllFiles(dir: string): Promise<string[]> {
  const results: string[] = [];
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...(await collectAllFiles(full)));
    } else {
      results.push(full);
    }
  }
  return results;
}

const TEST_RECIPIENTS: RecipientInfo[] = [
  {
    id: 'age1pq1exampleprimary00000000000000000000000000000000000',
    label: 'SUPER-SECRET-HARDWARE-LABEL',
    kind: 'age-pq',
    isPostQuantum: true,
    isHardwareBacked: true,
  },
];

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.age$/i;

describe('VoidNativeBackend', () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-native-test-'));
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('initializes layout defaulting to jj with zero secret/label leakage in vault.json', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'personal',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      now: () => 1766448000000,
    });

    expect(backend.kind).toBe('void-native');
    expect(backend.supportsEncryptedIndex).toBe(true);
    expect(backend.supportsNativePQ).toBe(true);

    await backend.init();

    expect(vcs.initOptions).toEqual([{ preferredVcs: 'jj' }]);
    expect(vcs.commits).toEqual(['void: init vault']);

    const headerRaw = await fs.readFile(path.join(tmpDir, 'vault.json'), 'utf8');
    expect(headerRaw).not.toContain('SUPER-SECRET-HARDWARE-LABEL');
    const header = JSON.parse(headerRaw);
    expect(header).toEqual({
      format: 'void-native',
      version: 1,
      cryptoSuite: 'age-mlkem768-x25519',
      recipients: [
        {
          id: TEST_RECIPIENTS[0].id,
          kind: 'age-pq',
          isPostQuantum: true,
          isHardwareBacked: true,
        },
      ],
      createdAt: 1766448000000,
    });

    const recipients = await backend.getRecipients();
    expect(recipients).toEqual(header.recipients);

    // Supports explicit git fallback override
    const gitDir = path.join(tmpDir, 'git-vault');
    const gitVcs = createMockVcsAdapter('git');
    const gitBackend = new VoidNativeBackend({
      id: 'fallback',
      repoPath: gitDir,
      cryptoProvider: crypto,
      vcsAdapter: gitVcs,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await gitBackend.init({ preferredVcs: 'git' });
    expect(gitVcs.initOptions).toEqual([{ preferredVcs: 'git' }]);
  });

  it('performs full CRUD with opaque UUIDs, zero plaintext leakage on disk or VCS commits, and independent decryption', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'work',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      now: () => 2000,
    });
    await backend.init();

    const secretEntry: VaultEntry = {
      id: '',
      path: 'bank/chase-checking',
      type: 'login',
      tags: ['finance', 'sensitive-tag'],
      updatedAt: 2000,
      brokerable: false,
      secret: 'ultra-secret-password-9876',
      metadata: { username: 'alice@example.com' },
      body: 'Routing number notes',
    };

    await backend.put(secretEntry, { userInitiated: true });

    const summaries = await backend.list();
    expect(summaries).toHaveLength(1);
    const uuid = summaries[0].id;
    expect(summaries[0].path).toBe('bank/chase-checking');
    expect(summaries[0].tags).toEqual(['finance', 'sensitive-tag']);
    expect(summaries[0].vaultId).toBe('work');

    // Lookup by UUID and by logical path both work
    const byUuid = await backend.get(uuid, { userInitiated: true });
    const byPath = await backend.get('bank/chase-checking', { userInitiated: true });
    expect(byUuid).toEqual(byPath);
    expect(byUuid.secret).toBe('ultra-secret-password-9876');
    expect(byUuid.metadata.username).toBe('alice@example.com');

    // Verify zero plaintext leakage across ALL filenames and file contents on disk
    const allFiles = await collectAllFiles(tmpDir);
    const entryFiles = await fs.readdir(path.join(tmpDir, 'entries'));
    expect(entryFiles).toHaveLength(1);
    expect(entryFiles[0]).toMatch(UUID_REGEX);

    // No stray .tmp files left behind
    expect(allFiles.some((f) => f.endsWith('.tmp'))).toBe(false);

    const forbiddenStrings = [
      'bank/chase-checking',
      'chase',
      'finance',
      'sensitive-tag',
      'ultra-secret-password-9876',
      'alice@example.com',
      'Routing number notes',
    ];
    for (const file of allFiles) {
      const content = await fs.readFile(file);
      const asText = content.toString('utf8');
      for (const token of forbiddenStrings) {
        expect(file, `Filename leaked '${token}'`).not.toContain(token);
        expect(asText, `File ${file} leaked '${token}'`).not.toContain(token);
      }
    }

    // Verify opaque VCS commit messages leak ZERO metadata
    for (const msg of vcs.commits) {
      for (const token of forbiddenStrings) {
        expect(msg, `Commit message leaked '${token}'`).not.toContain(token);
      }
    }
    expect(vcs.commits).toEqual(['void: init vault', 'void: update entry']);

    // Verify independent external decryption (zero vendor lock-in)
    const decryptedIndexJson = externalMockAgeDecrypt(
      await fs.readFile(path.join(tmpDir, 'index.age'))
    ).toString('utf8');
    const decryptedIndex = JSON.parse(decryptedIndexJson) as VoidNativeIndex;
    expect(decryptedIndex.entries[uuid].path).toBe('bank/chase-checking');

    const decryptedEntryJson = externalMockAgeDecrypt(
      await fs.readFile(path.join(tmpDir, 'entries', `${uuid}.age`))
    ).toString('utf8');
    expect(JSON.parse(decryptedEntryJson).secret).toBe('ultra-secret-password-9876');

    // Delete entry removes ciphertext and writes tombstone
    await backend.delete('bank/chase-checking', { userInitiated: true });
    expect(await backend.list()).toEqual([]);
    await expect(backend.get(uuid, {})).rejects.toThrow(EntryNotFoundError);
    expect(await fs.readdir(path.join(tmpDir, 'entries'))).toEqual([]);
    expect(vcs.commits.at(-1)).toBe('void: remove entry');

    const indexAfterDel = JSON.parse(
      externalMockAgeDecrypt(await fs.readFile(path.join(tmpDir, 'index.age'))).toString('utf8')
    ) as VoidNativeIndex;
    expect(indexAfterDel.tombstones[uuid]).toBeDefined();
  });

  it('cleans up .tmp file atomically on encryption/write failure', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'atomic',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await backend.init();

    // Put once to succeed, then force encrypt failure
    vi.spyOn(crypto, 'encrypt').mockRejectedValueOnce(new Error('disk full mock'));
    await expect(
      backend.put(
        {
          id: '',
          path: 'work/fail',
          type: 'note',
          tags: [],
          updatedAt: 100,
          brokerable: false,
          secret: 'nope',
          metadata: {},
          body: '',
        },
        {}
      )
    ).rejects.toThrow('disk full mock');

    const allFiles = await collectAllFiles(tmpDir);
    expect(allFiles.some((f) => f.endsWith('.tmp'))).toBe(false);
    expect(await backend.list()).toEqual([]);
    expect(vcs.commits).toEqual(['void: init vault']);
  });

  it('streams binary attachments in RAM with opaque blob UUID, 50 MiB cap, and zeroization', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'bin',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      maxBinarySizeBytes: 1024, // Small cap for fast unit test
    });
    await backend.init();

    await backend.put(
      {
        id: '',
        path: 'docs/passport-scan.pdf',
        type: 'binary',
        tags: ['id'],
        updatedAt: 100,
        brokerable: false,
        secret: '',
        metadata: { filename: 'passport-scan.pdf' },
        body: '',
      },
      {}
    );

    const payload = Buffer.from('PDF-BINARY-SECRET-BYTES-1234567890');
    const originalCopy = Buffer.from(payload);
    await backend.writeBinaryStream('docs/passport-scan.pdf', Readable.from([payload]), {});

    // Input buffer was zeroized in finally
    expect(payload.every((b) => b === 0)).toBe(true);

    // Opaque blob filename — never contains original filename
    const blobFiles = await fs.readdir(path.join(tmpDir, 'blobs'));
    expect(blobFiles).toHaveLength(1);
    expect(blobFiles[0]).toMatch(UUID_REGEX);
    expect(blobFiles[0]).not.toContain('passport');

    // Read back matches original bytes exactly
    const stream = await backend.readBinaryStream('docs/passport-scan.pdf', {});
    const readBack = await readStreamToBuffer(stream);
    expect(readBack.equals(originalCopy)).toBe(true);

    // Exceeding size limit rejects with PolicyViolationError and zeroizes chunk
    const oversized = Buffer.alloc(2048, 0x42);
    await expect(
      backend.writeBinaryStream('docs/passport-scan.pdf', Readable.from([oversized]), {})
    ).rejects.toThrow(PolicyViolationError);
    expect(oversized.every((b) => b === 0)).toBe(true);

    // Deleting entry removes associated blob too
    await backend.delete('docs/passport-scan.pdf', {});
    expect(await fs.readdir(path.join(tmpDir, 'blobs'))).toEqual([]);
  });

  it('caches decrypted index in RAM and re-decrypts after purgeVolatileState()', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'ram',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await backend.init();

    const decryptsBefore = crypto.decryptCalls;
    await backend.list();
    await backend.list();
    // Cached in RAM — zero additional decrypts after init
    expect(crypto.decryptCalls).toBe(decryptsBefore);

    backend.purgeVolatileState();
    await backend.list();
    expect(crypto.decryptCalls).toBe(decryptsBefore + 1);
  });

  it('performs 3-way multi-device sync merge with conflict copies and BrokerPolicy trust approval/rejection', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const uShared = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const uPolicy = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    const uConflict = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';

    const baseIndex = createEmptyVoidNativeIndex(1000);
    baseIndex.entries[uShared] = {
      uuid: uShared,
      path: 'work/db',
      type: 'login',
      tags: ['v1'],
      updatedAt: 1000,
      brokerable: false,
    };
    baseIndex.entries[uPolicy] = {
      uuid: uPolicy,
      path: 'work/openai',
      type: 'api_credential',
      tags: ['ai'],
      updatedAt: 1000,
      brokerable: false,
      policy: createDefaultDenyPolicy(),
    };

    const localIndex = structuredClone(baseIndex);
    localIndex.entries[uShared].tags = ['local-edit'];
    localIndex.entries[uShared].updatedAt = 1500;
    localIndex.updatedAt = 1500;

    const remoteIndex = structuredClone(baseIndex);
    remoteIndex.entries[uShared].tags = ['remote-edit'];
    remoteIndex.entries[uShared].updatedAt = 1800;
    const escalatedPolicy: BrokerPolicy = {
      brokerable: true,
      allow_raw_read: false,
      allowed_hosts: ['api.openai.com'],
      inject_mode: 'http_header',
      header_template: 'Authorization: Bearer {{secret}}',
      require_touch: true,
      max_lease_seconds: 600,
    };
    remoteIndex.entries[uPolicy].brokerable = true;
    remoteIndex.entries[uPolicy].policy = escalatedPolicy;
    remoteIndex.entries[uPolicy].updatedAt = 1900;
    remoteIndex.updatedAt = 1900;

    const backend = new VoidNativeBackend({
      id: 'sync-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      generateUuid: () => uConflict,
      now: () => 2000,
      readRevisionIndex: async (rev) => {
        if (rev === 'base') return baseIndex;
        if (rev === 'local') return localIndex;
        return remoteIndex;
      },
    });
    await backend.init();

    // Seed entry files so get() and conflict copy materialization succeed
    await backend.put(
      {
        id: uShared,
        path: 'work/db',
        type: 'login',
        tags: ['local-edit'],
        updatedAt: 1500,
        brokerable: false,
        secret: 'db-pass',
        metadata: {},
        body: '',
      },
      {}
    );
    await backend.put(
      {
        id: uPolicy,
        path: 'work/openai',
        type: 'api_credential',
        tags: ['ai'],
        updatedAt: 1000,
        brokerable: false,
        secret: 'sk-test-123',
        metadata: {},
        body: '',
        policy: createDefaultDenyPolicy(),
      },
      {}
    );

    await backend.sync();
    expect(vcs.syncCalls).toBe(1);
    expect(vcs.commits.at(-1)).toBe('void: sync index');

    // Conflict copy preserved and readable
    const conflicts = backend.getLastMergeConflicts();
    expect(conflicts).toHaveLength(1);
    expect(conflicts[0].conflictUuid).toBe(uConflict);

    const conflictEntry = await backend.get(uConflict, {});
    expect(conflictEntry.path).toBe('work/db (conflict)');
    expect(conflictEntry.secret).toBe('db-pass');

    // Remote BrokerPolicy escalation blocked until explicitly approved
    const pending = backend.getPendingPolicyEscalations();
    expect(pending).toHaveLength(1);
    expect(pending[0].uuid).toBe(uPolicy);

    const guarded = await backend.get(uPolicy, {});
    expect(guarded.brokerable).toBe(false);
    expect(guarded.policy).toEqual(createDefaultDenyPolicy());

    // Explicit approval activates the policy and commits opaquely
    await backend.approvePolicyEscalation(uPolicy);
    expect(backend.getPendingPolicyEscalations()).toEqual([]);
    const approved = await backend.get(uPolicy, {});
    expect(approved.brokerable).toBe(true);
    expect(approved.policy).toEqual(escalatedPolicy);
    expect(vcs.commits.at(-1)).toBe('void: update policy');
  });

  it('rejectPolicyEscalation retains safe policy and clears pending queue', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const uPolicy = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd';

    const baseIndex = createEmptyVoidNativeIndex(1000);
    baseIndex.entries[uPolicy] = {
      uuid: uPolicy,
      path: 'work/key',
      type: 'api_credential',
      tags: [],
      updatedAt: 1000,
      brokerable: false,
      policy: createDefaultDenyPolicy(),
    };
    const remoteIndex = structuredClone(baseIndex);
    remoteIndex.entries[uPolicy].brokerable = true;
    remoteIndex.entries[uPolicy].policy = {
      ...createDefaultDenyPolicy(),
      brokerable: true,
      allow_raw_read: true,
    };

    const backend = new VoidNativeBackend({
      id: 'reject-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      readRevisionIndex: async (rev) => (rev === 'remote' ? remoteIndex : baseIndex),
    });
    await backend.init();
    await backend.put(
      {
        id: uPolicy,
        path: 'work/key',
        type: 'api_credential',
        tags: [],
        updatedAt: 1000,
        brokerable: false,
        secret: 's3cr3t',
        metadata: {},
        body: '',
        policy: createDefaultDenyPolicy(),
      },
      {}
    );

    await backend.sync();
    expect(backend.getPendingPolicyEscalations()).toHaveLength(1);

    await backend.rejectPolicyEscalation(uPolicy);
    expect(backend.getPendingPolicyEscalations()).toEqual([]);

    const entry = await backend.get(uPolicy, {});
    expect(entry.brokerable).toBe(false);
    expect(entry.policy).toEqual(createDefaultDenyPolicy());
  });
});
