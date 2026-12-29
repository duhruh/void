import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  VAULT_README_FILENAME,
  VOID_README_MARKER,
  detectNestedProjectContext,
  generateVaultReadme,
  inspectVaultReadme,
  sanitizeRemoteUrlForReadme,
  writeVaultReadme,
} from './vaultReadme';
import { GitSyncAdapter } from '../sync/gitSyncAdapter';
import type { VcsSyncAdapter } from './types';

const execFileAsync = promisify(execFile);

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'void-readme-test-'): Promise<string> {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
  }
});

describe('vaultReadme', () => {
  it('sanitizes remote URLs and strips/rejects credentials and query params', () => {
    expect(sanitizeRemoteUrlForReadme('git@github.com:duhruh/my-vault.git')).toBe(
      'git@github.com:duhruh/my-vault.git'
    );
    expect(sanitizeRemoteUrlForReadme('https://github.com/duhruh/my-vault.git')).toBe(
      'https://github.com/duhruh/my-vault.git'
    );
    expect(sanitizeRemoteUrlForReadme('ssh://git@github.com/duhruh/my-vault.git')).toBe(
      'ssh://git@github.com/duhruh/my-vault.git'
    );
    // Reject embedded credentials, tokens, queries, fragments, and control chars
    expect(sanitizeRemoteUrlForReadme('https://user:secret@github.com/duhruh/my-vault.git')).toBeNull();
    expect(sanitizeRemoteUrlForReadme('https://github.com/duhruh/my-vault.git?token=abc')).toBeNull();
    expect(sanitizeRemoteUrlForReadme('https://github.com/duhruh/my-vault.git#frag')).toBeNull();
    expect(sanitizeRemoteUrlForReadme('git@github.com:duhruh/vault.git\nInjected')).toBeNull();
    expect(sanitizeRemoteUrlForReadme('')).toBeNull();
  });

  it('generates tailored LF-normalized Markdown for void-native, age-git, and gopass', () => {
    const nativeMd = generateVaultReadme({
      alias: 'personal',
      kind: 'void-native',
      vcs: 'jj',
      remoteUrl: 'git@github.com:duhruh/personal.git',
    });
    expect(nativeMd.startsWith(VOID_README_MARKER)).toBe(true);
    expect(nativeMd).not.toContain('\r\n');
    expect(nativeMd).toContain('personal — Void Encrypted Vault');
    expect(nativeMd).toContain('index.age');
    expect(nativeMd).toContain('entries/');
    expect(nativeMd).toContain('blobs/');
    expect(nativeMd).toContain('age --decrypt -i ~/.config/age/key.txt index.age');
    expect(nativeMd).toContain('git@github.com:duhruh/personal.git');
    expect(nativeMd).toContain('https://duhruh.me/void/docs.html');
    expect(nativeMd).toContain('https://github.com/duhruh/void/blob/main/docs/void-native-format.md');
    expect(nativeMd).toContain('https://github.com/duhruh/void/blob/main/docs/agent-broker.md');
    expect(nativeMd).toContain('https://duhruh.me/void/android.html');

    const ageGitMd = generateVaultReadme({
      alias: 'team',
      kind: 'age-git',
      vcs: 'git',
    });
    expect(ageGitMd).toContain('.age-recipients');
    expect(ageGitMd).toContain('<entry>.age');
    expect(ageGitMd).toContain('<file>.bin.age');

    const gopassMd = generateVaultReadme({
      alias: 'legacy',
      kind: 'gopass',
      vcs: 'git',
    });
    expect(gopassMd).toContain('.gpg-id');
    expect(gopassMd).toContain('gopass show');
    expect(gopassMd).toContain('Upgrade to Age PQ');
  });

  it('generates nested directory README with relative path and .gitattributes tips without absolute paths', () => {
    const md = generateVaultReadme({
      alias: 'secrets',
      kind: 'void-native',
      vcs: 'git',
      isNested: true,
      relativeSubdir: 'infra/secrets',
      remoteUrl: 'https://user:token@github.com/acme/repo.git',
    });
    expect(md).toContain('secrets — Void Encrypted Directory');
    expect(md).toContain('infra/secrets/');
    expect(md).toContain('Nested Project Tips');
    expect(md).toContain('*.age binary');
    expect(md).toContain('Mount Existing Vault');
    expect(md).not.toContain('token');
    expect(md).not.toContain('user:token');
  });

  it('detects standalone vs nested VCS directories and existing README ownership', async () => {
    const parent = await makeTempDir();
    const nestedDir = path.join(parent, 'packages', 'secrets');
    await fs.promises.mkdir(path.join(parent, '.git'), { recursive: true });
    await fs.promises.mkdir(nestedDir, { recursive: true });

    const nestedCtx = await detectNestedProjectContext(nestedDir);
    expect(nestedCtx).toEqual({
      isNested: true,
      hasOwnVcs: false,
      relativeSubdir: 'packages/secrets',
    });

    const missingStatus = await inspectVaultReadme(nestedDir, {
      alias: 'secrets',
      kind: 'void-native',
      vcs: 'git',
    });
    expect(missingStatus.exists).toBe(false);
    expect(missingStatus.isVoidManaged).toBe(false);
    expect(missingStatus.isNested).toBe(true);
    expect(missingStatus.relativeSubdir).toBe('packages/secrets');
    expect(missingStatus.previewMarkdown).toContain('packages/secrets/');
    expect(missingStatus.previewMarkdown).not.toContain(parent);

    // Custom README
    await fs.promises.writeFile(path.join(nestedDir, VAULT_README_FILENAME), '# Custom Notes\n', 'utf8');
    const customStatus = await inspectVaultReadme(nestedDir, {
      alias: 'secrets',
      kind: 'void-native',
      vcs: 'git',
    });
    expect(customStatus.exists).toBe(true);
    expect(customStatus.isVoidManaged).toBe(false);

    // Void-managed README
    await fs.promises.writeFile(
      path.join(nestedDir, VAULT_README_FILENAME),
      `${VOID_README_MARKER}\n# Void\n`,
      'utf8'
    );
    const voidStatus = await inspectVaultReadme(nestedDir, {
      alias: 'secrets',
      kind: 'void-native',
      vcs: 'git',
    });
    expect(voidStatus.exists).toBe(true);
    expect(voidStatus.isVoidManaged).toBe(true);

    // Standalone repo inside nested path wins over ancestor
    const ownRepo = path.join(parent, 'standalone');
    await fs.promises.mkdir(path.join(ownRepo, '.jj'), { recursive: true });
    expect(await detectNestedProjectContext(ownRepo)).toEqual({
      isNested: false,
      hasOwnVcs: true,
    });
  });

  it('respects overwrite flag and invokes commitFiles without touching unrelated files', async () => {
    const dir = await makeTempDir();
    await fs.promises.mkdir(path.join(dir, '.git'), { recursive: true });
    const commitFiles = vi.fn().mockResolvedValue(undefined);
    const commit = vi.fn().mockResolvedValue(undefined);
    const mockAdapter: VcsSyncAdapter = {
      kind: 'git',
      detect: vi.fn().mockResolvedValue(true),
      init: vi.fn().mockResolvedValue(undefined),
      commit,
      commitFiles,
      sync: vi.fn().mockResolvedValue({ ok: true, kind: 'git', pulled: false, pushed: false }),
      status: vi.fn().mockResolvedValue({ kind: 'git', repoPath: dir, clean: true, modifiedFiles: [], hasConflicts: false }),
    };

    const first = await writeVaultReadme({
      repoPath: dir,
      alias: 'vault',
      kind: 'void-native',
      vcs: 'git',
      overwrite: false,
      commit: true,
      vcsAdapter: mockAdapter,
    });
    expect(first.written).toBe(true);
    expect(first.overwrote).toBe(false);
    expect(first.committed).toBe(true);
    expect(commitFiles).toHaveBeenCalledWith(dir, ['README.md'], 'void: add vault README.md');
    expect(commit).not.toHaveBeenCalled();

    // Custom edit should NOT be overwritten when overwrite is false
    const readmePath = path.join(dir, VAULT_README_FILENAME);
    await fs.promises.writeFile(readmePath, '# Keep Me\n', 'utf8');
    commitFiles.mockClear();

    const skipped = await writeVaultReadme({
      repoPath: dir,
      alias: 'vault',
      kind: 'void-native',
      vcs: 'git',
      overwrite: false,
      commit: true,
      vcsAdapter: mockAdapter,
    });
    expect(skipped.written).toBe(false);
    expect(skipped.skippedExisting).toBe(true);
    expect(await fs.promises.readFile(readmePath, 'utf8')).toBe('# Keep Me\n');
    expect(commitFiles).not.toHaveBeenCalled();

    // Overwrite when explicitly opted in
    const overwritten = await writeVaultReadme({
      repoPath: dir,
      alias: 'vault',
      kind: 'void-native',
      vcs: 'git',
      overwrite: true,
      commit: true,
      vcsAdapter: mockAdapter,
    });
    expect(overwritten.written).toBe(true);
    expect(overwritten.overwrote).toBe(true);
    expect(overwritten.committed).toBe(true);
    expect(await fs.promises.readFile(readmePath, 'utf8')).toContain(VOID_README_MARKER);
    expect(commitFiles).toHaveBeenCalledWith(dir, ['README.md'], 'void: update vault README.md');
  });

  it('commits only README.md in a real nested git repo leaving parent dirty files untouched', async () => {
    const parent = await makeTempDir('void-nested-git-');
    const nestedVault = path.join(parent, 'subdir', 'vault');
    await fs.promises.mkdir(nestedVault, { recursive: true });

    await execFileAsync('git', ['init', '-b', 'main'], { cwd: parent });
    await execFileAsync('git', ['config', 'user.email', 'test@example.com'], { cwd: parent });
    await execFileAsync('git', ['config', 'user.name', 'Test User'], { cwd: parent });
    await fs.promises.writeFile(path.join(parent, 'app.txt'), 'initial\n', 'utf8');
    await execFileAsync('git', ['add', 'app.txt'], { cwd: parent });
    await execFileAsync('git', ['commit', '-m', 'init'], { cwd: parent });

    // Introduce an unrelated dirty edit in parent repo
    await fs.promises.writeFile(path.join(parent, 'app.txt'), 'dirty edit\n', 'utf8');
    await fs.promises.writeFile(path.join(parent, 'untracked.tmp'), 'leave me alone\n', 'utf8');

    const adapter = new GitSyncAdapter();
    const res = await writeVaultReadme({
      repoPath: nestedVault,
      alias: 'vault',
      kind: 'void-native',
      vcs: 'git',
      overwrite: false,
      commit: true,
      vcsAdapter: adapter,
    });

    expect(res.written).toBe(true);
    expect(res.isNested).toBe(true);
    expect(res.relativeSubdir).toBe('subdir/vault');
    expect(res.committed).toBe(true);

    const { stdout: committedFiles } = await execFileAsync(
      'git',
      ['show', '--name-only', '--pretty=format:', 'HEAD'],
      { cwd: parent }
    );
    expect(committedFiles.trim()).toBe('subdir/vault/README.md');

    const { stdout: statusOut } = await execFileAsync('git', ['status', '--porcelain'], { cwd: parent });
    expect(statusOut).toContain(' M app.txt');
    expect(statusOut).toContain('?? untracked.tmp');
    expect(statusOut).not.toContain('README.md');
  });

  it('writes cleanly with committed: false when directory has no VCS', async () => {
    const dir = await makeTempDir();
    const res = await writeVaultReadme({
      repoPath: dir,
      alias: 'local-only',
      kind: 'age-git',
      vcs: 'git',
      overwrite: false,
      commit: true,
      vcsAdapter: new GitSyncAdapter(),
    });
    expect(res.ok).toBe(true);
    expect(res.written).toBe(true);
    expect(res.committed).toBe(false);
    expect(res.isNested).toBe(false);
    expect(await fs.promises.readFile(path.join(dir, VAULT_README_FILENAME), 'utf8')).toContain(
      'local-only — Void Encrypted Vault'
    );
  });
});
