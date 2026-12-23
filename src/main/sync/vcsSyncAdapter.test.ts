import * as path from 'path';
import { describe, it, expect, vi } from 'vitest';
import {
  createVcsSyncAdapter,
  detectVcsAdapter,
  isJjInstalled,
} from './vcsSyncAdapter';

describe('vcsSyncAdapter factory', () => {
  it('probes jj installation via jj --version', async () => {
    const okRunner = vi.fn().mockResolvedValue({ stdout: 'jj 0.25.0\n', stderr: '', exitCode: 0 });
    expect(await isJjInstalled({ runCommand: okRunner })).toBe(true);

    const missingRunner = vi.fn().mockResolvedValue({
      stdout: '',
      stderr: '',
      exitCode: 1,
      error: new Error('ENOENT'),
    });
    expect(await isJjInstalled({ runCommand: missingRunner })).toBe(false);
  });

  it('prefers jj over git when both .jj and .git exist (colocated repo)', async () => {
    const repo = path.resolve('/colocated');
    const adapter = await detectVcsAdapter(repo, {
      existsSync: (p) => p === path.join(repo, '.jj') || p === path.join(repo, '.git'),
    });
    expect(adapter?.kind).toBe('jj');
  });

  it('detects git when only .git exists and null when neither exists', async () => {
    const repo = path.resolve('/git-only');
    const gitAdapter = await detectVcsAdapter(repo, {
      existsSync: (p) => p === path.join(repo, '.git'),
    });
    expect(gitAdapter?.kind).toBe('git');

    const none = await detectVcsAdapter(repo, { existsSync: () => false });
    expect(none).toBeNull();
  });

  it('defaults new repos to jj when installed, falling back to git when absent', async () => {
    const jjPresent = await createVcsSyncAdapter({
      deps: {
        runCommand: vi.fn().mockResolvedValue({ stdout: 'jj 0.25.0\n', stderr: '', exitCode: 0 }),
        existsSync: () => false,
      },
    });
    expect(jjPresent.kind).toBe('jj');

    const jjAbsent = await createVcsSyncAdapter({
      deps: {
        runCommand: vi.fn().mockResolvedValue({ stdout: '', stderr: '', exitCode: 1, error: new Error('ENOENT') }),
        existsSync: () => false,
      },
    });
    expect(jjAbsent.kind).toBe('git');
  });

  it('honors explicit preferredVcs override for new repos and auto-detects existing repos', async () => {
    const forcedGit = await createVcsSyncAdapter({
      preferredVcs: 'git',
      deps: {
        runCommand: vi.fn().mockResolvedValue({ stdout: 'jj 0.25.0\n', stderr: '', exitCode: 0 }),
        existsSync: () => false,
      },
    });
    expect(forcedGit.kind).toBe('git');

    const repo = path.resolve('/existing-git');
    const detected = await createVcsSyncAdapter({
      preferredVcs: 'jj',
      repoPath: repo,
      deps: {
        existsSync: (p) => p === path.join(repo, '.git'),
      },
    });
    expect(detected.kind).toBe('git');
  });

  it('does not hijack an unrelated parent repo for non-existent or empty directories', async () => {
    const parent = path.resolve('/parent');
    const missingChild = path.join(parent, 'new-vault');
    const emptyChild = path.join(parent, 'empty-vault');
    const existingChild = path.join(parent, 'nested-vault');

    const existsSync = (p: string) =>
      p === path.join(parent, '.git') || p === emptyChild || p === existingChild;
    const readdirSync = (p: string) => {
      if (p === emptyChild) return [];
      if (p === existingChild) return ['entries'];
      throw new Error('ENOENT');
    };

    expect(await detectVcsAdapter(missingChild, { existsSync, readdirSync })).toBeNull();
    expect(await detectVcsAdapter(emptyChild, { existsSync, readdirSync })).toBeNull();

    // Non-empty directory or explicit opt-in allows ancestor detection
    expect((await detectVcsAdapter(existingChild, { existsSync, readdirSync }))?.kind).toBe('git');
    expect(
      (await detectVcsAdapter(missingChild, { existsSync, readdirSync }, { allowAncestorDetection: true }))?.kind
    ).toBe('git');
  });
});
