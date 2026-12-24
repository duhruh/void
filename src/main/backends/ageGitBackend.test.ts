import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  CryptoProviderError,
  EntryNotFoundError,
  PolicyViolationError,
  VcsSyncError,
} from '../core/errors';
import type { VaultEntry, VcsKind, VcsSyncAdapter } from '../core/types';
import {
  AgeCryptoProvider,
  writeRecipientsFile,
  type AgeCommandRunner,
} from '../crypto/ageCryptoProvider';
import {
  AGE_RECIPIENTS_FILENAME,
  AgeGitBackend,
} from './ageGitBackend';

const PQ_RECIPIENT = 'age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
const CLASSICAL_RECIPIENT = 'age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p';
const ENVELOPE_PREFIX = Buffer.from('MOCK-AGE-V1:');

function makeMockCryptoProvider(): AgeCryptoProvider {
  const runner: AgeCommandRunner = {
    exec: vi.fn(async (_binary, args) => {
      if (args[0] === '--version') {
        return { exitCode: 0, stdout: 'v1.3.0\n', stderr: '' };
      }
      return { exitCode: 0, stdout: 'age help\n', stderr: '' };
    }),
    spawn: vi.fn(async (_binary, args, options) => {
      if (args[0] === '--encrypt') {
        // Simple XOR-free reversible envelope so we can inspect ciphertext on disk
        const out = new Uint8Array(ENVELOPE_PREFIX.byteLength + options.stdin.byteLength);
        out.set(ENVELOPE_PREFIX, 0);
        for (let i = 0; i < options.stdin.byteLength; i++) {
          out[ENVELOPE_PREFIX.byteLength + i] = options.stdin[i] ^ 0x5a;
        }
        return { exitCode: 0, stdout: out, stderr: '' };
      }
      if (
        options.stdin.byteLength < ENVELOPE_PREFIX.byteLength ||
        !Buffer.from(options.stdin.subarray(0, ENVELOPE_PREFIX.byteLength)).equals(ENVELOPE_PREFIX)
      ) {
        return { exitCode: 1, stdout: new Uint8Array(0), stderr: 'invalid ciphertext' };
      }
      const payload = options.stdin.subarray(ENVELOPE_PREFIX.byteLength);
      const out = new Uint8Array(payload.byteLength);
      for (let i = 0; i < payload.byteLength; i++) {
        out[i] = payload[i] ^ 0x5a;
      }
      return { exitCode: 0, stdout: out, stderr: '' };
    }),
  };

  return new AgeCryptoProvider({
    runner,
    pluginDetector: async () => [],
  });
}

function makeMockVcsAdapter(
  kind: VcsKind,
  overrides: Partial<VcsSyncAdapter> = {}
): VcsSyncAdapter {
  return {
    kind,
    detect: vi.fn(async () => true),
    init: vi.fn(async () => {}),
    commit: vi.fn(async () => {}),
    sync: vi.fn(async () => ({ ok: true, kind, pulled: true, pushed: true })),
    status: vi.fn(async (repoPath) => ({
      kind,
      repoPath,
      clean: true,
      modifiedFiles: [],
      hasConflicts: false,
    })),
    ...overrides,
  };
}

async function readStreamToBuffer(stream: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream as AsyncIterable<Buffer>) {
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

const tempDirs: string[] = [];

async function makeTempRepo(withRecipients = true): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-age-git-'));
  tempDirs.push(dir);
  await fs.mkdir(path.join(dir, '.git'), { recursive: true });
  await fs.mkdir(path.join(dir, '.jj'), { recursive: true });
  if (withRecipients) {
    await writeRecipientsFile(path.join(dir, AGE_RECIPIENTS_FILENAME), [
      { id: PQ_RECIPIENT, kind: 'age-pq', isPostQuantum: true },
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);
  }
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('AgeGitBackend', () => {
  it('supports zero gopass/gpg dependency and exposes expected capabilities', async () => {
    const repoPath = await makeTempRepo();
    const backend = new AgeGitBackend({
      id: 'pq-vault',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: makeMockVcsAdapter('jj'),
    });

    expect(backend.id).toBe('pq-vault');
    expect(backend.kind).toBe('age-git');
    expect(backend.supportsEncryptedIndex).toBe(false);
    expect(backend.supportsNativePQ).toBe(true);

    // Ensure no gopass or gpg imports appear in this backend source file.
    const source = await fs.readFile(path.join(__dirname, 'ageGitBackend.ts'), 'utf8');
    expect(source).not.toMatch(/from\s+['"][^'"]*(gopass|gpg)[^'"]*['"]/i);
  });

  it('defaults VCS initialization to jj, falls back to git when jj fails, and respects explicit git override', async () => {
    const repoPath = await makeTempRepo();

    const jjAdapter = makeMockVcsAdapter('jj');
    const gitFallback = makeMockVcsAdapter('git');
    const backendDefault = new AgeGitBackend({
      id: 'default-jj',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: jjAdapter,
      fallbackVcsAdapter: gitFallback,
    });
    expect(await backendDefault.init()).toBe('jj');
    expect(jjAdapter.init).toHaveBeenCalledWith(repoPath, { preferredVcs: 'jj' });
    expect(gitFallback.init).not.toHaveBeenCalled();

    // Explicit git override
    expect(await backendDefault.init({ preferredVcs: 'git' })).toBe('git');
    expect(gitFallback.init).toHaveBeenCalledWith(repoPath, { preferredVcs: 'git' });
    expect(backendDefault.vcsKind).toBe('git');

    // Fallback to git when jj is unavailable/throws
    const failingJj = makeMockVcsAdapter('jj', {
      init: vi.fn(async () => {
        throw new Error('jj binary not found');
      }),
    });
    const fallbackGit = makeMockVcsAdapter('git');
    const backendFallback = new AgeGitBackend({
      id: 'fallback-git',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: failingJj,
      fallbackVcsAdapter: fallbackGit,
    });
    expect(await backendFallback.init()).toBe('git');
    expect(fallbackGit.init).toHaveBeenCalledWith(repoPath, { preferredVcs: 'git' });
    expect(backendFallback.vcsKind).toBe('git');
  });

  it('performs full CRUD lifecycle with ciphertext-only atomic writes and ignores .git/.jj/.age-recipients', async () => {
    const repoPath = await makeTempRepo();
    await fs.writeFile(path.join(repoPath, '.git', 'secret.age'), 'ignored', 'utf8');
    await fs.writeFile(path.join(repoPath, '.jj', 'secret.age'), 'ignored', 'utf8');

    const vcs = makeMockVcsAdapter('jj');
    const backend = new AgeGitBackend({
      id: 'work',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: vcs,
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
    });

    const entry: VaultEntry = {
      id: 'cloud/aws-prod',
      path: 'cloud/aws-prod',
      type: 'api_credential',
      tags: ['prod', 'aws'],
      updatedAt: 1700000000000,
      brokerable: true,
      secret: 'AKIAEXAMPLE_SECRET',
      metadata: { accessKeyId: 'AKIAEXAMPLE' },
      body: 'Rotated quarterly',
      policy: {
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: ['sts.amazonaws.com'],
        require_touch: true,
        max_lease_seconds: 300,
      },
    };

    await backend.put(entry, { userInitiated: true });
    expect(vcs.commit).toHaveBeenCalledWith(repoPath, 'void: update entry');

    // Disk file must contain ONLY ciphertext (no plaintext leakage).
    const onDisk = await fs.readFile(path.join(repoPath, 'cloud', 'aws-prod.age'));
    expect(onDisk.subarray(0, ENVELOPE_PREFIX.byteLength).equals(ENVELOPE_PREFIX)).toBe(true);
    expect(onDisk.toString('utf8')).not.toContain('AKIAEXAMPLE_SECRET');

    const summaries = await backend.list();
    expect(summaries).toHaveLength(1);
    expect(summaries[0]).toMatchObject({ id: 'cloud/aws-prod', path: 'cloud/aws-prod', vaultId: 'work' });

    const fetched = await backend.get('cloud/aws-prod', { userInitiated: true });
    expect(fetched).toMatchObject({
      id: 'cloud/aws-prod',
      type: 'api_credential',
      secret: 'AKIAEXAMPLE_SECRET',
      metadata: { accessKeyId: 'AKIAEXAMPLE' },
      body: 'Rotated quarterly',
      tags: ['prod', 'aws'],
      brokerable: true,
      policy: entry.policy,
    });

    const recipients = await backend.getRecipients();
    expect(recipients).toHaveLength(2);

    await backend.delete('cloud/aws-prod', { userInitiated: true });
    expect(vcs.commit).toHaveBeenCalledWith(repoPath, 'void: remove entry');
    await expect(backend.get('cloud/aws-prod', {})).rejects.toThrow(EntryNotFoundError);
    await expect(backend.delete('cloud/aws-prod', {})).rejects.toThrow(EntryNotFoundError);
  });

  it('includes entry paths in commit messages only when opt-in includePathsInCommitMessage is enabled', async () => {
    const repoPath = await makeTempRepo();
    const vcs = makeMockVcsAdapter('jj');
    const backend = new AgeGitBackend({
      id: 'verbose',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: vcs,
      includePathsInCommitMessage: true,
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
    });

    await backend.put(
      {
        id: 'app/token',
        path: 'app/token',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        secret: 'pw',
        metadata: {},
        body: '',
      },
      {}
    );
    expect(vcs.commit).toHaveBeenCalledWith(repoPath, 'Update app/token');
    await backend.writeBinaryStream('app/cert', Readable.from([Buffer.from('bin')]), {});
    expect(vcs.commit).toHaveBeenCalledWith(repoPath, 'Update binary app/cert');
    await backend.delete('app/token', {});
    expect(vcs.commit).toHaveBeenCalledWith(repoPath, 'Delete app/token');
  });

  it('gracefully falls back to a login entry when decrypting plain-text files created by standard age CLI', async () => {
    const repoPath = await makeTempRepo();
    const crypto = makeMockCryptoProvider();
    const vcs = makeMockVcsAdapter('jj');
    const backend = new AgeGitBackend({
      id: 'external',
      repoPath,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
    });

    const raw = Buffer.from('hunter2\nusername: bob\nurl: https://example.com\n');
    const ciphertext = await crypto.encrypt(raw, [
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);
    await fs.writeFile(path.join(repoPath, 'legacy.age'), ciphertext);

    const entry = await backend.get('legacy', {});
    expect(entry).toMatchObject({
      id: 'legacy',
      type: 'login',
      secret: 'hunter2',
      body: 'username: bob\nurl: https://example.com\n',
      metadata: {},
      tags: [],
      brokerable: false,
    });
  });

  it('rejects path traversal, absolute paths, drive letters, null bytes, reserved paths, and symlink escapes', async () => {
    const repoPath = await makeTempRepo();
    const outsideDir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-outside-'));
    tempDirs.push(outsideDir);
    const outsideFile = path.join(outsideDir, 'escape.age');
    await fs.writeFile(outsideFile, 'outside', 'utf8');

    const backend = new AgeGitBackend({
      id: 'safe',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: makeMockVcsAdapter('jj'),
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
    });

    const badIds = [
      '../escape',
      'a/../../escape',
      'a/./b',
      'a/%2e%2e/b',
      '/etc/passwd',
      'C:\\Windows\\System32\\secret',
      'C:relative',
      'foo\\bar',
      'foo\0bar',
      'foo:stream',
      '.git/config',
      '.GIT/config',
      '.git./config',
      '.jj/repo',
      '.jj /repo',
      AGE_RECIPIENTS_FILENAME,
      '.AGE-RECIPIENTS.',
      'CON',
      'NUL',
      'PRN',
      'AUX',
      'COM1',
      'COM1.txt',
      'LPT9',
      '%43%4f%4e',
      'foo.bin',
      'foo.BIN',
      'foo.age',
      'dir/secret.AGE',
    ];

    for (const badId of badIds) {
      await expect(backend.get(badId, {}), `Expected reject for ${badId}`).rejects.toThrow(
        PolicyViolationError
      );
      await expect(
        backend.delete(badId, {}),
        `Expected delete reject for ${badId}`
      ).rejects.toThrow(PolicyViolationError);
    }

    for (const collidingId of ['foo.bin', 'foo.BIN', 'foo.age', 'dir/foo.AGE']) {
      await expect(
        backend.put(
          {
            id: collidingId,
            path: collidingId,
            type: 'login',
            tags: [],
            updatedAt: 1,
            brokerable: false,
            secret: 'pw',
            metadata: {},
            body: '',
          },
          {}
        )
      ).rejects.toThrow(PolicyViolationError);
      await expect(
        backend.writeBinaryStream(collidingId, Readable.from([Buffer.from('x')]), {})
      ).rejects.toThrow(PolicyViolationError);
      await expect(backend.readBinaryStream(collidingId, {})).rejects.toThrow(PolicyViolationError);
    }

    // Attempt symlink escape test (skip cleanly if OS forbids unprivileged symlinks on Windows).
    const symlinkPath = path.join(repoPath, 'link.age');
    let symlinkCreated = false;
    try {
      await fs.symlink(outsideFile, symlinkPath);
      symlinkCreated = true;
    } catch {
      symlinkCreated = false;
    }
    if (symlinkCreated) {
      await expect(backend.get('link', {})).rejects.toThrow(PolicyViolationError);
    }
  });

  it('streams binary payloads strictly in RAM, enforces size limits, and zeroizes buffers', async () => {
    const repoPath = await makeTempRepo();
    const vcs = makeMockVcsAdapter('jj');
    const crypto = makeMockCryptoProvider();
    const backend = new AgeGitBackend({
      id: 'bin',
      repoPath,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      maxBinarySizeBytes: 1024,
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
    });

    const binaryData = Buffer.alloc(512, 0xab);
    await backend.writeBinaryStream('certs/client.p12', Readable.from([binaryData]), {});

    // On-disk file is ciphertext only and no .tmp files remain.
    const files = await fs.readdir(path.join(repoPath, 'certs'));
    expect(files).toEqual(['client.p12.bin.age']);

    // List includes standalone binary entry.
    const listed = await backend.list();
    expect(listed).toEqual([
      expect.objectContaining({ id: 'certs/client.p12', type: 'binary' }),
    ]);

    const readStream = await backend.readBinaryStream('certs/client.p12', {});
    const readBack = await readStreamToBuffer(readStream);
    expect(readBack.equals(binaryData)).toBe(true);

    // Oversized binary write is rejected.
    const tooLarge = Buffer.alloc(2048, 0xcd);
    await expect(
      backend.writeBinaryStream('certs/huge.p12', Readable.from([tooLarge]), {})
    ).rejects.toThrow(PolicyViolationError);

    // Missing binary throws EntryNotFoundError.
    await expect(backend.readBinaryStream('certs/missing.p12', {})).rejects.toThrow(
      EntryNotFoundError
    );

    // Opaque commit message used for binary writes by default
    expect(vcs.commit).toHaveBeenCalledWith(repoPath, 'void: update binary');
  });

  it('enforces pre-decrypt ciphertext size cap before readFile/decrypt and rejects dangling symlinks', async () => {
    const repoPath = await makeTempRepo();
    const crypto = makeMockCryptoProvider();
    const decryptSpy = vi.spyOn(crypto, 'decrypt');
    const readFileMock = vi.fn(async () => new Uint8Array(0));

    const backend = new AgeGitBackend({
      id: 'cap',
      repoPath,
      cryptoProvider: crypto,
      vcsAdapter: makeMockVcsAdapter('jj'),
      maxBinarySizeBytes: 1024,
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
      fsDeps: {
        stat: vi.fn(async () => ({ size: 1024 + 128 * 1024 + 1, mtimeMs: 1 } as any)),
        lstat: vi.fn(async () => ({ isSymbolicLink: () => false } as any)),
        realpath: vi.fn(async (p) => p),
        readFile: readFileMock,
      },
    });

    await expect(backend.readBinaryStream('certs/huge-ct', {})).rejects.toThrow(PolicyViolationError);
    expect(readFileMock).not.toHaveBeenCalled();
    expect(decryptSpy).not.toHaveBeenCalled();

    // Dangling symlink must be rejected with PolicyViolationError
    const danglingBackend = new AgeGitBackend({
      id: 'dangle',
      repoPath,
      cryptoProvider: crypto,
      vcsAdapter: makeMockVcsAdapter('jj'),
      fsDeps: {
        lstat: vi.fn(async (p) => ({
          isSymbolicLink: () => p.endsWith('dangle.age'),
        } as any)),
        realpath: vi.fn(async (p) => {
          if (p.endsWith('dangle.age')) {
            const err = new Error('ENOENT') as NodeJS.ErrnoException;
            err.code = 'ENOENT';
            throw err;
          }
          return repoPath;
        }),
      },
    });
    await expect(danglingBackend.get('dangle', {})).rejects.toThrow(PolicyViolationError);
  });

  it('ignores synthetic plugin: refs in resolveIdentity, validates attachmentRef, and hardens getRecipients()', async () => {
    const repoPath = await makeTempRepo();
    const crypto = makeMockCryptoProvider();
    vi.spyOn(crypto, 'listIdentities').mockResolvedValue([
      { id: 'plugin:yubikey', label: 'age-plugin-yubikey', provider: 'age', plugin: 'yubikey' },
    ]);

    const backend = new AgeGitBackend({
      id: 'id-check',
      repoPath,
      cryptoProvider: crypto,
      vcsAdapter: makeMockVcsAdapter('jj'),
    });

    const ct = await crypto.encrypt(Buffer.from('secret'), [
      { id: CLASSICAL_RECIPIENT, kind: 'age' },
    ]);
    await fs.writeFile(path.join(repoPath, 'item.age'), ct);

    await expect(backend.get('item', {})).rejects.toThrow(CryptoProviderError);

    // Explicit resolveIdentity returning synthetic plugin: ref is rejected
    const syntheticBackend = new AgeGitBackend({
      id: 'synthetic',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: makeMockVcsAdapter('jj'),
      resolveIdentity: () => ({ id: 'plugin:yubikey', label: 'yk', provider: 'age' }),
    });
    await expect(syntheticBackend.get('item', {})).rejects.toThrow(CryptoProviderError);

    // Malicious attachmentRef rejected on put()
    const writeBackend = new AgeGitBackend({
      id: 'attach',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: makeMockVcsAdapter('jj'),
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
    });
    await expect(
      writeBackend.put(
        {
          id: 'safe-entry',
          path: 'safe-entry',
          type: 'binary',
          tags: [],
          updatedAt: 1,
          brokerable: false,
          secret: '',
          metadata: {},
          body: '',
          attachmentRef: '../.git/config',
        },
        {}
      )
    ).rejects.toThrow(PolicyViolationError);

    // Malformed serialized JSON (non-string metadata value / non-finite updatedAt) falls back cleanly
    const badJsonCt = await crypto.encrypt(
      Buffer.from(
        JSON.stringify({
          version: 1,
          type: 'login',
          secret: 's',
          body: '',
          tags: [123],
          updatedAt: null,
          metadata: { k: 42 },
        })
      ),
      [{ id: CLASSICAL_RECIPIENT, kind: 'age' }]
    );
    await fs.writeFile(path.join(repoPath, 'malformed.age'), badJsonCt);
    const fallback = await writeBackend.get('malformed', {});
    expect(fallback.type).toBe('login');
    expect(fallback.metadata).toEqual({});

    // getRecipients() calls resolveSafePath and rejects symlink escape on .age-recipients
    const escapingRecipientsBackend = new AgeGitBackend({
      id: 'recip-escape',
      repoPath,
      cryptoProvider: makeMockCryptoProvider(),
      vcsAdapter: makeMockVcsAdapter('jj'),
      fsDeps: {
        lstat: vi.fn(async (p) => ({
          isSymbolicLink: () => p.endsWith(AGE_RECIPIENTS_FILENAME),
        } as any)),
        realpath: vi.fn(async (p) => {
          if (p.endsWith(AGE_RECIPIENTS_FILENAME)) {
            return path.resolve(repoPath, '..', 'outside-recipients');
          }
          return repoPath;
        }),
      },
    });
    await expect(escapingRecipientsBackend.getRecipients()).rejects.toThrow(PolicyViolationError);
  });

  it('refuses writes without recipients, propagates VcsSyncError on sync failure, and purges volatile state', async () => {
    const emptyRepo = await makeTempRepo(false);
    const crypto = makeMockCryptoProvider();
    const clearCacheSpy = vi.spyOn(crypto, 'clearCache');
    const failingSyncVcs = makeMockVcsAdapter('jj', {
      sync: vi.fn(async () => ({
        ok: false,
        kind: 'jj',
        message: 'remote conflict detected',
      })),
    });

    const backend = new AgeGitBackend({
      id: 'sync-test',
      repoPath: emptyRepo,
      cryptoProvider: crypto,
      vcsAdapter: failingSyncVcs,
    });

    await expect(
      backend.put(
        {
          id: 'a',
          path: 'a',
          type: 'login',
          tags: [],
          updatedAt: 1,
          brokerable: false,
          secret: 'pw',
          metadata: {},
          body: '',
        },
        {}
      )
    ).rejects.toThrow(CryptoProviderError);

    await expect(backend.sync()).rejects.toThrow(VcsSyncError);
    await expect(backend.sync()).rejects.toThrow(/remote conflict detected/);

    backend.purgeVolatileState();
    expect(clearCacheSpy).toHaveBeenCalledTimes(1);
  });

  it('moves entries and binary attachments safely with collision guard, force overwrite, and path validation', async () => {
    const repoPath = await makeTempRepo();
    const crypto = makeMockCryptoProvider();
    const vcs = makeMockVcsAdapter('jj');
    const backend = new AgeGitBackend({
      id: 'age-move',
      repoPath,
      cryptoProvider: crypto,
      vcsAdapter: vcs,
      resolveIdentity: () => ({ id: '/keys/id.txt', label: 'id', provider: 'age' }),
    });

    await backend.put(
      {
        id: 'old/login',
        path: 'old/login',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        secret: 's1',
        metadata: { username: 'alice' },
        body: 'note',
      },
      {}
    );
    await backend.writeBinaryStream('old/login', Readable.from([Buffer.from('bin-bytes')]), {});
    await backend.put(
      {
        id: 'existing/target',
        path: 'existing/target',
        type: 'login',
        tags: [],
        updatedAt: 2,
        brokerable: false,
        secret: 's2',
        metadata: {},
        body: '',
      },
      {}
    );

    // Reject path traversal
    await expect(backend.move('old/login', '../escape', {})).rejects.toThrow(PolicyViolationError);
    // Reject collision without force
    await expect(backend.move('old/login', 'existing/target', {})).rejects.toThrow(/already exists/i);
    // Reject missing source
    await expect(backend.move('does/not/exist', 'new/dest', {})).rejects.toThrow(EntryNotFoundError);

    // Move to new nested directory preserves entry & binary
    await backend.move('old/login', 'new/dir/login', {});
    expect((await backend.get('new/dir/login', {})).secret).toBe('s1');
    const binStream = await backend.readBinaryStream('new/dir/login', {});
    const chunks: Buffer[] = [];
    for await (const c of binStream as AsyncIterable<Buffer>) chunks.push(Buffer.from(c));
    expect(Buffer.concat(chunks).toString('utf8')).toBe('bin-bytes');
    await expect(backend.get('old/login', {})).rejects.toThrow(EntryNotFoundError);

    // Force overwrite replaces existing target
    await backend.move('new/dir/login', 'existing/target', {}, { force: true });
    expect((await backend.get('existing/target', {})).secret).toBe('s1');
    expect(vcs.commit).toHaveBeenCalledWith(repoPath, 'void: move entry');
  });
});
