import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { VoidNativeBackend } from '../backends/voidNativeBackend';
import type { CryptoProvider, IdentityRef, RecipientInfo, VaultEntry } from '../core/types';
import { GitSyncAdapter } from './gitSyncAdapter';
import { JjSyncAdapter } from './jjSyncAdapter';

const TEST_RECIPIENTS: RecipientInfo[] = [
  { id: 'age1pq1testrecipient000000000000000000000000000000000000000000', kind: 'age-pq', isPostQuantum: true },
];

const TEST_IDENTITY: IdentityRef = {
  id: 'mock-id',
  label: 'Mock Identity',
  provider: 'age',
  isPostQuantum: true,
};

function createDeterministicMockCrypto(onDecrypt?: () => void): CryptoProvider {
  const prefix = Buffer.from('MOCKAGE1:', 'utf8');
  return {
    kind: 'age',
    supportsPQ: true,
    async encrypt(plaintext: Uint8Array) {
      return new Uint8Array(Buffer.concat([prefix, Buffer.from(plaintext)]));
    },
    async decrypt(ciphertext: Uint8Array) {
      onDecrypt?.();
      const buf = Buffer.from(ciphertext);
      if (buf.subarray(0, prefix.length).compare(prefix) !== 0) {
        throw new Error('Invalid mock age envelope');
      }
      return new Uint8Array(buf.subarray(prefix.length));
    },
    async listIdentities() {
      return [TEST_IDENTITY];
    },
    async healthCheck() {
      return { provider: 'age', available: true, supportsPQ: true, checks: [] };
    },
  };
}

function hasBinary(bin: string): boolean {
  try {
    execFileSync(bin, ['--version'], { stdio: 'ignore', windowsHide: true });
    return true;
  } catch {
    return false;
  }
}

const TEST_GIT_ENV = {
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
  GIT_AUTHOR_NAME: 'Void Test',
  GIT_AUTHOR_EMAIL: 'test@void.local',
  GIT_COMMITTER_NAME: 'Void Test',
  GIT_COMMITTER_EMAIL: 'test@void.local',
};

function configureGitIdentity(repoDir: string) {
  execFileSync('git', ['config', 'user.email', 'test@void.local'], { cwd: repoDir, windowsHide: true });
  execFileSync('git', ['config', 'user.name', 'Void Test'], { cwd: repoDir, windowsHide: true });
}

function makeEntry(entryPath: string, secret: string): VaultEntry {
  return {
    id: entryPath,
    path: entryPath,
    type: 'login',
    tags: [],
    updatedAt: Date.now(),
    brokerable: false,
    secret,
    metadata: {},
    body: '',
  };
}

describe('Real VCS bare-remote sync integration', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-sync-e2e-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('syncs VoidNativeBackend end-to-end with real git (first push, clone, fast-forward, diverged 3-way merge)', async () => {
    const bareDir = path.join(tmpDir, 'remote.git');
    const device1Dir = path.join(tmpDir, 'device1');
    const device2Dir = path.join(tmpDir, 'device2');

    execFileSync('git', ['init', '--bare', '-b', 'main', bareDir], { windowsHide: true });

    let decryptCount1 = 0;
    const git1 = new GitSyncAdapter(undefined, { env: TEST_GIT_ENV });
    const backend1 = new VoidNativeBackend({
      id: 'personal',
      repoPath: device1Dir,
      cryptoProvider: createDeterministicMockCrypto(() => { decryptCount1 += 1; }),
      vcsAdapter: git1,
      getRecipients: () => TEST_RECIPIENTS,
      deviceId: 'device-1',
    });

    await backend1.init({ defaultBranch: 'main' });
    configureGitIdentity(device1Dir);

    await backend1.put(makeEntry('site/one', 'secret-1'), {});
    await git1.setRemote(device1Dir, bareDir);

    // First push to empty bare remote -> zero extra decrypts!
    const preSyncDecrypts = decryptCount1;
    await backend1.sync();
    expect(decryptCount1).toBe(preSyncDecrypts);

    // Clone on device 2
    const git2 = new GitSyncAdapter(undefined, { env: TEST_GIT_ENV });
    await git2.clone(bareDir, device2Dir);
    configureGitIdentity(device2Dir);
    const backend2 = new VoidNativeBackend({
      id: 'personal',
      repoPath: device2Dir,
      cryptoProvider: createDeterministicMockCrypto(),
      vcsAdapter: git2,
      getRecipients: () => TEST_RECIPIENTS,
      deviceId: 'device-2',
    });

    expect((await backend2.list()).map((e) => e.path)).toEqual(['site/one']);
    expect((await backend2.get('site/one', {})).secret).toBe('secret-1');

    // Diverged edits on both devices
    await backend1.put(makeEntry('site/from-dev1', 'dev1-secret'), {});
    await backend2.put(makeEntry('site/from-dev2', 'dev2-secret'), {});

    // Device 1 pushes first
    await backend1.sync();
    // Device 2 syncs -> hits index.age conflict, runs 3-way merge, commits & pushes!
    await backend2.sync();

    const dev2Paths = (await backend2.list()).map((e) => e.path).sort();
    expect(dev2Paths).toEqual(['site/from-dev1', 'site/from-dev2', 'site/one']);

    // Device 1 fast-forwards and sees both secrets
    await backend1.sync();
    const dev1Paths = (await backend1.list()).map((e) => e.path).sort();
    expect(dev1Paths).toEqual(['site/from-dev1', 'site/from-dev2', 'site/one']);
    expect((await backend1.get('site/from-dev2', {})).secret).toBe('dev2-secret');
  });

  const jjAvailable = hasBinary('jj');
  it.skipIf(!jjAvailable)(
    'syncs VoidNativeBackend end-to-end with real jj (first push, clone, fast-forward, diverged 3-way merge)',
    async () => {
      const bareDir = path.join(tmpDir, 'remote-jj.git');
      const device1Dir = path.join(tmpDir, 'jj-device1');
      const device2Dir = path.join(tmpDir, 'jj-device2');

      execFileSync('git', ['init', '--bare', '-b', 'main', bareDir], { windowsHide: true });

      let decryptCount1 = 0;
      const jj1 = new JjSyncAdapter();
      const backend1 = new VoidNativeBackend({
        id: 'personal',
        repoPath: device1Dir,
        cryptoProvider: createDeterministicMockCrypto(() => { decryptCount1 += 1; }),
        vcsAdapter: jj1,
        getRecipients: () => TEST_RECIPIENTS,
        deviceId: 'jj-dev-1',
      });

      await backend1.init({ defaultBranch: 'main' });
      execFileSync('jj', ['config', 'set', '--repo', 'user.email', 'test@void.local'], { cwd: device1Dir, windowsHide: true });
      execFileSync('jj', ['config', 'set', '--repo', 'user.name', 'Void Test'], { cwd: device1Dir, windowsHide: true });
      await backend1.put(makeEntry('jj/one', 'jj-secret-1'), {});
      await jj1.setRemote(device1Dir, bareDir);

      // First push to empty remote -> zero extra decrypts!
      const preSyncDecrypts = decryptCount1;
      await backend1.sync();
      expect(decryptCount1).toBe(preSyncDecrypts);

      // Clone on device 2
      const jj2 = new JjSyncAdapter();
      await jj2.clone(bareDir, device2Dir);
      execFileSync('jj', ['config', 'set', '--repo', 'user.email', 'test@void.local'], { cwd: device2Dir, windowsHide: true });
      execFileSync('jj', ['config', 'set', '--repo', 'user.name', 'Void Test'], { cwd: device2Dir, windowsHide: true });
      const backend2 = new VoidNativeBackend({
        id: 'personal',
        repoPath: device2Dir,
        cryptoProvider: createDeterministicMockCrypto(),
        vcsAdapter: jj2,
        getRecipients: () => TEST_RECIPIENTS,
        deviceId: 'jj-dev-2',
      });

      expect((await backend2.list()).map((e) => e.path)).toEqual(['jj/one']);
      expect((await backend2.get('jj/one', {})).secret).toBe('jj-secret-1');

      // Diverged edits on both devices
      await backend1.put(makeEntry('jj/from-dev1', 'jj-dev1-secret'), {});
      await backend2.put(makeEntry('jj/from-dev2', 'jj-dev2-secret'), {});

      // Device 1 pushes first
      await backend1.sync();
      // Device 2 syncs -> merges main & main@origin, resolves 3-way index.age, commits & pushes!
      await backend2.sync();

      const dev2Paths = (await backend2.list()).map((e) => e.path).sort();
      expect(dev2Paths).toEqual(['jj/from-dev1', 'jj/from-dev2', 'jj/one']);

      // Device 1 fast-forwards and sees both secrets
      await backend1.sync();
      const dev1Paths = (await backend1.list()).map((e) => e.path).sort();
      expect(dev1Paths).toEqual(['jj/from-dev1', 'jj/from-dev2', 'jj/one']);
      expect((await backend1.get('jj/from-dev2', {})).secret).toBe('jj-dev2-secret');
    },
    30_000
  );
});
