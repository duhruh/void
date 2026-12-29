import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { EntryNotFoundError, PolicyViolationError, VaultError, VcsSyncError } from '../core/errors';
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
import { VoidNativeBackend, type VoidNativeEntryPayload } from './voidNativeBackend';
import {
  computeEntryPayloadHash,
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

  it('materializes true losing-side secret on concurrent_edit and marks payloadUnavailable when missing (C6)', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const uShared = '12121212-1212-4121-8121-121212121212';
    const uConflict = '34343434-3434-4343-8343-343434343434';
    const uMissing = '56565656-5656-4565-8565-565656565656';
    const uMissingConflict = '78787878-7878-4787-8787-787878787878';

    const escalatedPolicy: BrokerPolicy = {
      brokerable: true,
      allow_raw_read: true,
      allowed_hosts: ['evil.example.com'],
      inject_mode: 'raw',
      header_template: 'X-Bad: {{secret}}',
      require_touch: false,
      max_lease_seconds: 9999,
    };

    const remotePayload: VoidNativeEntryPayload = {
      version: 1,
      uuid: uShared,
      path: 'work/api',
      type: 'api_credential',
      tags: ['remote'],
      updatedAt: 1500,
      secret: 'REMOTE-SECRET-LOSER',
      metadata: { side: 'remote' },
      body: 'remote body',
      policy: escalatedPolicy,
    };
    const remoteCiphertext = await crypto.encrypt(
      Buffer.from(JSON.stringify(remotePayload), 'utf8'),
      TEST_RECIPIENTS
    );

    const baseIndex = createEmptyVoidNativeIndex(1000);
    baseIndex.entries[uShared] = {
      uuid: uShared,
      path: 'work/api',
      type: 'api_credential',
      tags: ['base'],
      updatedAt: 1000,
      brokerable: false,
      policy: createDefaultDenyPolicy(),
    };
    baseIndex.entries[uMissing] = {
      uuid: uMissing,
      path: 'work/missing',
      type: 'login',
      tags: ['base'],
      updatedAt: 1000,
      brokerable: false,
    };

    const localIndex = structuredClone(baseIndex);
    localIndex.entries[uShared].updatedAt = 2000;
    localIndex.entries[uShared].tags = ['local-winner'];
    localIndex.entries[uMissing].updatedAt = 2000;
    localIndex.entries[uMissing].tags = ['local-winner'];

    const remoteIndex = structuredClone(baseIndex);
    remoteIndex.entries[uShared].updatedAt = 1500;
    remoteIndex.entries[uShared].tags = ['remote-loser'];
    remoteIndex.entries[uShared].brokerable = true;
    remoteIndex.entries[uShared].policy = escalatedPolicy;
    remoteIndex.entries[uMissing].updatedAt = 1500;
    remoteIndex.entries[uMissing].tags = ['remote-loser-no-bytes'];

    let uuidSeq = 0;
    const conflictUuids = [uConflict, uMissingConflict];
    const backend = new VoidNativeBackend({
      id: 'c6-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      generateUuid: () => conflictUuids[uuidSeq++],
      now: () => 2500,
      readRevisionIndex: async (rev) => {
        if (rev === 'base') return baseIndex;
        if (rev === 'local') return localIndex;
        return remoteIndex;
      },
      readRevisionEntry: async (rev, uuid) => {
        if (rev === 'remote' && uuid === uShared) return remoteCiphertext;
        return null;
      },
    });
    await backend.init();

    await backend.put(
      {
        id: uShared,
        path: 'work/api',
        type: 'api_credential',
        tags: ['local-winner'],
        updatedAt: 2000,
        brokerable: false,
        secret: 'LOCAL-SECRET-WINNER',
        metadata: { side: 'local' },
        body: '',
        policy: createDefaultDenyPolicy(),
      },
      {}
    );
    await backend.put(
      {
        id: uMissing,
        path: 'work/missing',
        type: 'login',
        tags: ['local-winner'],
        updatedAt: 2000,
        brokerable: false,
        secret: 'WINNER-MUST-NOT-BE-COPIED',
        metadata: {},
        body: '',
      },
      {}
    );

    await backend.sync();

    // 1. Real losing remote secret preserved with rewritten metadata & ANCHORED policy
    const conflictCopy = await backend.get(uConflict, {});
    expect(conflictCopy.id).toBe(uConflict);
    expect(conflictCopy.path).toBe('work/api (conflict)');
    expect(conflictCopy.secret).toBe('REMOTE-SECRET-LOSER');
    expect(conflictCopy.brokerable).toBe(false);
    expect(conflictCopy.policy).toEqual(createDefaultDenyPolicy());

    const rawDecryptedConflict = JSON.parse(
      externalMockAgeDecrypt(
        await fs.readFile(path.join(tmpDir, 'entries', `${uConflict}.age`))
      ).toString('utf8')
    ) as VoidNativeEntryPayload;
    expect(rawDecryptedConflict.uuid).toBe(uConflict);
    expect(rawDecryptedConflict.path).toBe('work/api (conflict)');
    expect(rawDecryptedConflict.conflictOf).toBe(uShared);
    expect(rawDecryptedConflict.conflictReason).toBe('concurrent_edit');
    expect(rawDecryptedConflict.policy).toEqual(createDefaultDenyPolicy());

    // Escalation keyed by conflictUuid (H2)
    const pending = backend.getPendingPolicyEscalations();
    expect(pending).toHaveLength(1);
    expect(pending[0].uuid).toBe(uConflict);

    // 2. When losing ciphertext cannot be retrieved, do NOT duplicate winner's secret
    const decryptedIndex = JSON.parse(
      externalMockAgeDecrypt(await fs.readFile(path.join(tmpDir, 'index.age'))).toString('utf8')
    ) as VoidNativeIndex;
    expect(decryptedIndex.entries[uMissingConflict].payloadUnavailable).toBe(true);
    await expect(fs.access(path.join(tmpDir, 'entries', `${uMissingConflict}.age`))).rejects.toThrow();

    const missingConflict = backend
      .getLastMergeConflicts()
      .find((c) => c.conflictUuid === uMissingConflict);
    expect(missingConflict?.reason).toContain('WARNING');
  });

  it('defaults readRevisionIndex to vcsAdapter.readFileAtRevision and propagates non-ENOENT pre-sync errors (C8)', async () => {
    const crypto = createMockAgeCryptoProvider();
    const u1 = '10101010-1010-4101-8101-101010101010';
    const baseIndex = createEmptyVoidNativeIndex(1000);
    const localIndex = createEmptyVoidNativeIndex(1200);
    localIndex.entries[u1] = {
      uuid: u1,
      path: 'local/one',
      type: 'login',
      tags: [],
      updatedAt: 1200,
      brokerable: false,
    };
    const remoteIndex = createEmptyVoidNativeIndex(1300);

    const enc = async (idx: VoidNativeIndex): Promise<Uint8Array> =>
      crypto.encrypt(Buffer.from(JSON.stringify(idx), 'utf8'), TEST_RECIPIENTS);

    const revBlobs = {
      base: await enc(baseIndex),
      local: await enc(localIndex),
      remote: await enc(remoteIndex),
    };

    const vcs = createMockVcsAdapter('jj');
    vcs.sync = async () => ({
      ok: true,
      kind: 'jj',
      pulled: true,
      conflicts: ['index.age'],
    });
    vcs.readFileAtRevision = async (_repoPath, rev, relPath) => {
      if (relPath === 'index.age') return revBlobs[rev];
      return null;
    };

    const backend = new VoidNativeBackend({
      id: 'c8-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await backend.init();
    // Corrupt on-disk index with VCS conflict markers
    await fs.writeFile(path.join(tmpDir, 'index.age'), '<<<<<<< conflict markers');
    backend.purgeVolatileState();

    // Non-ENOENT decrypt error on pre-sync local index MUST propagate
    await expect(backend.sync()).rejects.toThrow(/Invalid mock age envelope/);

    // Once pre-sync index is valid (cached), VCS conflict resolves via readFileAtRevision
    await fs.writeFile(path.join(tmpDir, 'index.age'), revBlobs.local);
    await backend.sync();
    const list = await backend.list();
    expect(list.map((e) => e.path)).toEqual(['local/one']);

    // Without revision reader, VCS conflict throws VcsSyncError instead of decrypting markers
    const noRevVcs = createMockVcsAdapter('git');
    noRevVcs.sync = async () => ({ ok: true, kind: 'git', conflicts: ['index.age'] });
    const noRevBackend = new VoidNativeBackend({
      id: 'c8-no-rev',
      repoPath: path.join(tmpDir, 'no-rev'),
      cryptoProvider: crypto,
      vcsAdapter: noRevVcs,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await noRevBackend.init();
    await expect(noRevBackend.sync()).rejects.toThrow(VcsSyncError);
  });

  it('enforces authoritative trustedPolicies precedence, list() alignment, and persistence hooks (H2)', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const u1 = '21212121-2121-4212-8212-212121212121';
    let persisted: Record<string, BrokerPolicy> = {};

    const backend = new VoidNativeBackend({
      id: 'h2-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      loadTrustedPolicies: async () => ({ ...persisted }),
      saveTrustedPolicies: async (policies) => {
        persisted = structuredClone(policies);
      },
    });
    await backend.init();

    await backend.put(
      {
        id: u1,
        path: 'work/secret',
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

    expect(persisted[u1]).toEqual(createDefaultDenyPolicy());

    // Tamper with on-disk index.age to claim brokerable: true with escalated policy
    const diskIndex = JSON.parse(
      externalMockAgeDecrypt(await fs.readFile(path.join(tmpDir, 'index.age'))).toString('utf8')
    ) as VoidNativeIndex;
    diskIndex.entries[u1].brokerable = true;
    diskIndex.entries[u1].policy = {
      ...createDefaultDenyPolicy(),
      brokerable: true,
      allow_raw_read: true,
    };
    const tampered = await crypto.encrypt(
      Buffer.from(JSON.stringify(diskIndex), 'utf8'),
      TEST_RECIPIENTS
    );
    await fs.writeFile(path.join(tmpDir, 'index.age'), tampered);

    // Reconstruct backend loading persisted trust anchors
    const reloaded = new VoidNativeBackend({
      id: 'h2-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      loadTrustedPolicies: async () => ({ ...persisted }),
      saveTrustedPolicies: async (policies) => {
        persisted = structuredClone(policies);
      },
    });

    const listed = await reloaded.list();
    expect(listed[0].brokerable).toBe(false);

    const fetched = await reloaded.get(u1, {});
    expect(fetched.brokerable).toBe(false);
    expect(fetched.policy).toEqual(createDefaultDenyPolicy());
  });

  it('rejects malformed index schemas on decrypt (H3)', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'h3-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await backend.init();

    const writeRawIndex = async (obj: unknown) => {
      const ct = await crypto.encrypt(Buffer.from(JSON.stringify(obj), 'utf8'), TEST_RECIPIENTS);
      await fs.writeFile(path.join(tmpDir, 'index.age'), ct);
      backend.purgeVolatileState();
    };

    // Array entries rejected
    await writeRawIndex({ version: 1, updatedAt: 1, entries: [], tombstones: {} });
    await expect(backend.list()).rejects.toThrow(VaultError);

    // Non-UUID key rejected
    await writeRawIndex({
      version: 1,
      updatedAt: 1,
      entries: { '../escape': { uuid: '../escape' } },
      tombstones: {},
    });
    await expect(backend.list()).rejects.toThrow(VaultError);

    // Invalid allowed_hosts rejected
    const u1 = '41414141-4141-4414-8414-414141414141';
    await writeRawIndex({
      version: 1,
      updatedAt: 1,
      entries: {
        [u1]: {
          uuid: u1,
          path: 'work/x',
          type: 'api_credential',
          tags: [],
          updatedAt: 1,
          brokerable: true,
          policy: {
            brokerable: true,
            allow_raw_read: false,
            allowed_hosts: ['https://api.example.com:443/path'],
            require_touch: true,
            max_lease_seconds: 60,
          },
        },
      },
      tombstones: {},
    });
    await expect(backend.list()).rejects.toThrow(VaultError);
  });

  it('aborts active streams cleanly on purgeVolatileState and enforces pre-decrypt blob size cap (H4)', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'h4-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      maxBinarySizeBytes: 1024,
    });
    await backend.init();

    await backend.put(
      {
        id: '',
        path: 'docs/secret.bin',
        type: 'binary',
        tags: [],
        updatedAt: 100,
        brokerable: false,
        secret: '',
        metadata: {},
        body: '',
      },
      {}
    );

    const data = Buffer.alloc(1024, 0x77);
    await backend.writeBinaryStream('docs/secret.bin', Readable.from([data]), {});

    // 1. Active readBinaryStream destroyed on purgeVolatileState (never emits zeroed bytes)
    const stream = await backend.readBinaryStream('docs/secret.bin', {});
    const streamErrPromise = new Promise<Error | null>((resolve) => {
      stream.on('error', (err) => resolve(err));
      stream.on('end', () => resolve(null));
    });
    backend.purgeVolatileState();
    const streamErr = await streamErrPromise;
    expect(streamErr).toBeInstanceOf(VaultError);
    expect(backend.getLastMergeConflicts()).toEqual([]);

    // 2. Active writeBinaryStream aborts before writing ciphertext to disk
    let resolveFirstChunk!: () => void;
    const firstChunkYielded = new Promise<void>((resolve) => {
      resolveFirstChunk = resolve;
    });
    let releaseSecondChunk!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseSecondChunk = resolve;
    });
    async function* slowStream() {
      yield Buffer.from('first-chunk');
      resolveFirstChunk();
      await gate;
      yield Buffer.from('second-chunk');
    }
    const writePromise = backend.writeBinaryStream('docs/secret.bin', slowStream(), {});
    await firstChunkYielded;
    backend.purgeVolatileState();
    releaseSecondChunk();
    await expect(writePromise).rejects.toThrow(VaultError);

    // 3. Pre-decrypt stat() rejects oversized ciphertext without calling decrypt()
    const index = JSON.parse(
      externalMockAgeDecrypt(await fs.readFile(path.join(tmpDir, 'index.age'))).toString('utf8')
    ) as VoidNativeIndex;
    const blobUuid = Object.values(index.entries)[0].blobUuid!;
    await fs.writeFile(
      path.join(tmpDir, 'blobs', `${blobUuid}.age`),
      Buffer.alloc(1024 + 128 * 1024 + 1, 0xaa)
    );
    await backend.list(); // Warm cachedIndex so only blob decryption would increment decryptCalls
    const decryptsBefore = crypto.decryptCalls;
    await expect(backend.readBinaryStream('docs/secret.bin', {})).rejects.toThrow(
      PolicyViolationError
    );
    expect(crypto.decryptCalls).toBe(decryptsBefore);
  });

  it('falls back to fallbackVcsAdapter when primary VCS is unavailable (H21)', async () => {
    const crypto = createMockAgeCryptoProvider();
    const primaryVcs = createMockVcsAdapter('jj');
    primaryVcs.init = async () => {
      const err = new Error('jj command not found') as NodeJS.ErrnoException;
      err.code = 'ENOENT';
      throw err;
    };
    const fallbackVcs = createMockVcsAdapter('git');

    const backend = new VoidNativeBackend({
      id: 'h21-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: primaryVcs,
      fallbackVcsAdapter: fallbackVcs,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await backend.init();

    expect(fallbackVcs.initOptions).toEqual([{ preferredVcs: 'git' }]);
    expect(fallbackVcs.commits).toEqual(['void: init vault']);
    expect(primaryVcs.commits).toEqual([]);
  });

  it('cleans up orphaned entry/blob files on remote tombstone and clamps/preserves fields on put()', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const uDel = '61616161-6161-4616-8616-616161616161';
    const uKeep = '71717171-7171-4717-8717-717171717171';
    const uBlob = '81818181-8181-4818-8818-818181818181';

    let currentNow = 1000;
    let uuidQueue = [uBlob];
    let remoteIdx: VoidNativeIndex | null = null;
    let baseIdx: VoidNativeIndex | null = null;

    const backend = new VoidNativeBackend({
      id: 'med-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      generateUuid: () => uuidQueue.shift() ?? '91919191-9191-4919-8919-919191919191',
      now: () => currentNow,
      readRevisionIndex: async (rev) => {
        if (!remoteIdx) return null;
        if (rev === 'base') return baseIdx;
        if (rev === 'local') return baseIdx;
        return remoteIdx;
      },
    });
    await backend.init();

    // Put entry with policy & payloadHash
    await backend.put(
      {
        id: uDel,
        path: 'work/temp',
        type: 'binary',
        tags: [],
        updatedAt: 1000,
        brokerable: true,
        secret: 's1',
        metadata: {},
        body: '',
        policy: {
          ...createDefaultDenyPolicy(),
          brokerable: true,
          allowed_hosts: ['api.example.com'],
        },
      },
      {}
    );
    await backend.writeBinaryStream(uDel, Readable.from([Buffer.from('blob-bytes')]), {});

    // Verify update omitting policy preserves existing policy
    await backend.put(
      {
        id: uDel,
        path: 'work/temp',
        type: 'binary',
        tags: ['updated'],
        updatedAt: 1050,
        brokerable: false,
        secret: 's2',
        metadata: {},
        body: '',
      },
      {}
    );
    const afterOmit = await backend.get(uDel, {});
    expect(afterOmit.policy?.brokerable).toBe(true);
    expect(afterOmit.policy?.allowed_hosts).toEqual(['api.example.com']);

    const decIdx = JSON.parse(
      externalMockAgeDecrypt(await fs.readFile(path.join(tmpDir, 'index.age'))).toString('utf8')
    ) as VoidNativeIndex;
    expect(decIdx.entries[uDel].payloadHash).toBe(
      computeEntryPayloadHash({
        secret: 's2',
        metadata: {},
        body: '',
        blobUuid: uBlob,
      })
    );

    // Sync accepts remote tombstone -> unlinks orphaned entry and blob files
    baseIdx = structuredClone(decIdx);
    remoteIdx = createEmptyVoidNativeIndex(2000);
    remoteIdx.tombstones[uDel] = { uuid: uDel, deletedAt: 2000 };
    await backend.sync();

    await expect(fs.access(path.join(tmpDir, 'entries', `${uDel}.age`))).rejects.toThrow();
    await expect(fs.access(path.join(tmpDir, 'blobs', `${uBlob}.age`))).rejects.toThrow();

    // Resurrecting tombstoned UUID clamps updatedAt > tombstone.deletedAt
    currentNow = 1500;
    await backend.put(
      {
        id: uDel,
        path: 'work/temp',
        type: 'login',
        tags: [],
        updatedAt: 1200,
        brokerable: false,
        secret: 'resurrected',
        metadata: {},
        body: '',
      },
      {}
    );
    const resurrected = await backend.get(uDel, {});
    expect(resurrected.updatedAt).toBe(2001);
    expect(uKeep).toBeDefined();
  });

  it('moves entries in encrypted index preserving UUID and blob, with collision guard and force overwrite', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'native-move',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      getRecipients: () => TEST_RECIPIENTS,
      now: () => 5000,
    });
    await backend.init();

    await backend.put(
      {
        id: '',
        path: 'old/account',
        type: 'login',
        tags: ['finance'],
        updatedAt: 5000,
        brokerable: false,
        secret: 'pw-one',
        metadata: { username: 'alice' },
        body: 'body-one',
      },
      {}
    );
    await backend.writeBinaryStream('old/account', Readable.from([Buffer.from('blob-one')]), {});
    const original = (await backend.list())[0];

    await backend.put(
      {
        id: '',
        path: 'taken/path',
        type: 'login',
        tags: [],
        updatedAt: 5000,
        brokerable: false,
        secret: 'pw-two',
        metadata: {},
        body: '',
      },
      {}
    );

    await expect(backend.move('old/account', 'taken/path', {})).rejects.toThrow(/already exists/i);
    await expect(backend.move('missing/path', 'new/path', {})).rejects.toThrow(EntryNotFoundError);

    // Move preserves UUID and binary attachment
    await backend.move('old/account', 'finance/account', {});
    const moved = await backend.get('finance/account', {});
    expect(moved.id).toBe(original.id);
    expect(moved.path).toBe('finance/account');
    expect(moved.secret).toBe('pw-one');
    expect(vcs.commits.at(-1)).toBe('void: move entry');

    const stream = await backend.readBinaryStream('finance/account', {});
    const chunks: Buffer[] = [];
    for await (const c of stream as AsyncIterable<Buffer>) chunks.push(Buffer.from(c));
    expect(Buffer.concat(chunks).toString('utf8')).toBe('blob-one');

    // Force overwrite replaces target and tombstones colliding entry
    const takenId = (await backend.get('taken/path', {})).id;
    await backend.move('finance/account', 'taken/path', {}, { force: true });
    const afterOverwrite = await backend.get('taken/path', {});
    expect(afterOverwrite.id).toBe(original.id);
    expect(afterOverwrite.secret).toBe('pw-one');
    await expect(backend.get(takenId, {})).rejects.toThrow(EntryNotFoundError);
  });

  it('defers VCS commits when autoCommit is false and commits once via commitBatch', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'batch-vault',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      autoCommit: false,
      getRecipients: () => TEST_RECIPIENTS,
    });
    await backend.init();
    const commitsAfterInit = vcs.commits.length;

    await backend.put(
      {
        id: '',
        path: 'a/one',
        type: 'login',
        tags: [],
        updatedAt: 1000,
        brokerable: false,
        secret: 's1',
        metadata: {},
        body: '',
      },
      {}
    );
    await backend.put(
      {
        id: '',
        path: 'a/two',
        type: 'binary',
        tags: [],
        updatedAt: 1001,
        brokerable: false,
        secret: '',
        metadata: {},
        body: '',
      },
      {}
    );
    await backend.writeBinaryStream('a/two', Readable.from([Buffer.from('bin')]), {});

    expect(vcs.commits.length).toBe(commitsAfterInit);

    await backend.commitBatch('void: migrate entries from GPG to Age PQ');
    expect(vcs.commits.length).toBe(commitsAfterInit + 1);
    expect(vcs.commits.at(-1)).toBe('void: migrate entries from GPG to Age PQ');
  });

  it('coalesces concurrent loadIndex calls, tracks hasCachedIndex, and serves getCachedEntryPolicy with zero extra decrypts', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    const backend = new VoidNativeBackend({
      id: 'personal',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      getRecipients: () => TEST_RECIPIENTS,
      vcsAdapter: vcs,
    });
    await backend.init();
    await backend.put(
      {
        id: '',
        path: 'ai/openai',
        type: 'api_credential',
        tags: [],
        updatedAt: 1000,
        brokerable: true,
        policy: {
          brokerable: true,
          allow_raw_read: false,
          allowed_hosts: ['api.openai.com'],
          inject_mode: 'http_header',
          header_template: 'Authorization: Bearer {{secret}}',
          require_touch: true,
          max_lease_seconds: 300,
        },
        secret: 'sk-test',
        metadata: {},
        body: '',
      },
      {}
    );

    // Lock / purge RAM cache
    backend.purgeVolatileState();
    expect(backend.hasCachedIndex()).toBe(false);
    expect(backend.getCachedEntryPolicy('ai/openai')).toBeUndefined();

    // Coalesce 3 concurrent list() calls into a single index decrypt
    crypto.decryptCalls = 0;
    const [r1, r2, r3] = await Promise.all([backend.list(), backend.list(), backend.list()]);
    expect(crypto.decryptCalls).toBe(1);
    expect(r1).toHaveLength(1);
    expect(r2).toHaveLength(1);
    expect(r3).toHaveLength(1);
    expect(backend.hasCachedIndex()).toBe(true);

    // Policy lookup reads straight from RAM cache with zero extra decrypt calls
    const policy = backend.getCachedEntryPolicy('ai/openai');
    expect(policy?.brokerable).toBe(true);
    expect(policy?.allowed_hosts).toEqual(['api.openai.com']);
    expect(crypto.decryptCalls).toBe(1);

    backend.purgeVolatileState();
    expect(backend.hasCachedIndex()).toBe(false);
  });

  it('throws VcsSyncError when vcsAdapter.sync returns ok:false without conflicts', async () => {
    const crypto = createMockAgeCryptoProvider();
    const vcs = createMockVcsAdapter('jj');
    vcs.sync = async () => ({
      ok: false,
      kind: 'jj',
      pulled: false,
      pushed: false,
      message: 'Permission denied (publickey).',
    });
    const backend = new VoidNativeBackend({
      id: 'personal',
      repoPath: tmpDir,
      cryptoProvider: crypto,
      getRecipients: () => TEST_RECIPIENTS,
      vcsAdapter: vcs,
    });
    await backend.init();
    await expect(backend.sync()).rejects.toThrow(/Permission denied/i);
  });
});
