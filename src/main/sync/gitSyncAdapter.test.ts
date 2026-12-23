import * as path from 'path';
import { describe, it, expect, vi } from 'vitest';
import { GitSyncAdapter } from './gitSyncAdapter';

describe('GitSyncAdapter', () => {
  it('detects .git at repoPath or ancestor directory', async () => {
    const markerDir = path.resolve('/vault');
    const adapter = new GitSyncAdapter({
      existsSync: (p) => p === path.join(markerDir, '.git'),
    });

    expect(await adapter.detect(path.join(markerDir, 'sub', 'nested'))).toBe(true);
    expect(await adapter.detect(markerDir)).toBe(true);
    expect(await adapter.detect(path.resolve('/other'))).toBe(false);
  });

  it('initializes git repo with optional defaultBranch and ensures directory exists', async () => {
    const order: string[] = [];
    const mkdirSync = vi.fn(() => { order.push('mkdir'); });
    const runCommand = vi.fn(async () => {
      order.push('git');
      return { stdout: '', stderr: '', exitCode: 0 };
    });
    const adapter = new GitSyncAdapter({ runCommand, mkdirSync });

    await adapter.init('/new-vault', { defaultBranch: 'main' });
    expect(mkdirSync).toHaveBeenCalledWith('/new-vault', { recursive: true });
    expect(runCommand).toHaveBeenCalledWith('git', ['init', '-b', 'main'], '/new-vault');
    expect(order).toEqual(['mkdir', 'git']);
  });

  it('stages and commits only when changes are staged', async () => {
    const runCommand = vi.fn()
      // First commit: changes present
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 }) // git add -A
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 1 }) // git diff --cached --quiet -> changes exist
      .mockResolvedValueOnce({ stdout: '[main abc] msg', stderr: '', exitCode: 0 }) // git commit
      // Second commit: clean working tree
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 }) // git add -A
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 }); // git diff --cached --quiet -> no changes

    const adapter = new GitSyncAdapter({ runCommand });

    await adapter.commit('/vault', 'feat: update entry');
    expect(runCommand).toHaveBeenCalledWith('git', ['commit', '-m', 'feat: update entry'], '/vault');

    runCommand.mockClear();
    await adapter.commit('/vault', 'noop');
    expect(runCommand).not.toHaveBeenCalledWith('git', ['commit', '-m', 'noop'], '/vault');
  });

  it('handles sync gracefully when no remote is configured', async () => {
    const runCommand = vi.fn().mockResolvedValue({ stdout: '', stderr: '', exitCode: 0 });
    const adapter = new GitSyncAdapter({ runCommand });

    const res = await adapter.sync('/vault');
    expect(res).toEqual({
      ok: true,
      kind: 'git',
      pulled: false,
      pushed: false,
      message: 'No remote configured.',
    });
  });

  it('pulls with rebase and pushes when remote exists', async () => {
    const runCommand = vi.fn()
      .mockResolvedValueOnce({ stdout: 'origin\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: 'Already up to date.\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 });

    const adapter = new GitSyncAdapter({ runCommand });
    const res = await adapter.sync('/vault');

    expect(res).toEqual({ ok: true, kind: 'git', pulled: true, pushed: true });
    expect(runCommand).toHaveBeenNthCalledWith(2, 'git', ['pull', '--rebase'], '/vault');
    expect(runCommand).toHaveBeenNthCalledWith(3, 'git', ['push'], '/vault');
  });

  it('reports conflicts cleanly when git pull --rebase conflicts', async () => {
    const runCommand = vi.fn()
      .mockResolvedValueOnce({ stdout: 'origin\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: 'CONFLICT (content): Merge conflict in a.age', exitCode: 1 })
      .mockResolvedValueOnce({
        stdout: '## main...origin/main [ahead 1, behind 1]\nUU a.age\n',
        stderr: '',
        exitCode: 0,
      });

    const adapter = new GitSyncAdapter({ runCommand });
    const res = await adapter.sync('/vault');

    expect(res.ok).toBe(false);
    expect(res.conflicts).toEqual(['a.age']);
  });

  it('parses git status --porcelain -b output accurately', async () => {
    const runCommand = vi.fn().mockResolvedValue({
      stdout: '## main...origin/main [ahead 2, behind 1]\n M entry1.age\n?? entry2.age\n',
      stderr: '',
      exitCode: 0,
    });
    const adapter = new GitSyncAdapter({ runCommand });
    const status = await adapter.status('/vault');

    expect(status).toEqual({
      kind: 'git',
      repoPath: '/vault',
      branch: 'main',
      ahead: 2,
      behind: 1,
      clean: false,
      modifiedFiles: ['entry1.age', 'entry2.age'],
      hasConflicts: false,
    });
  });

  it('returns ok:false without throwing when status() fails during pull error and notes rebase state', async () => {
    const runCommand = vi.fn()
      .mockResolvedValueOnce({ stdout: 'origin\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: 'fatal: rebase failed', exitCode: 128 })
      .mockResolvedValueOnce({ stdout: '', stderr: 'fatal: status broke', exitCode: 128 });

    const adapter = new GitSyncAdapter({
      runCommand,
      existsSync: (p) => p.replace(/\\/g, '/').endsWith('.git/rebase-merge'),
    });
    const res = await adapter.sync('/vault');
    expect(res.ok).toBe(false);
    expect(res.pushed).toBe(false);
    expect(res.message).toMatch(/rebase-in-progress/i);
  });

  it('reads files at base, local, and remote revisions and rejects path traversal', async () => {
    const runCommand = vi.fn().mockResolvedValue({ stdout: 'abc123\n', stderr: '', exitCode: 0 });
    const runCommandBuffer = vi.fn()
      .mockResolvedValueOnce({ stdout: Buffer.from([1, 2, 3]), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.from('remote-bytes'), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.from('base-bytes'), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.alloc(0), stderr: 'fatal: path missing', exitCode: 128 });

    const adapter = new GitSyncAdapter({ runCommand, runCommandBuffer });

    expect(Array.from((await adapter.readFileAtRevision('/vault', 'local', 'a/b.age'))!)).toEqual([1, 2, 3]);
    expect(runCommandBuffer).toHaveBeenNthCalledWith(1, 'git', ['show', 'HEAD:a/b.age'], '/vault');

    expect(Buffer.from((await adapter.readFileAtRevision('/vault', 'remote', 'a/b.age'))!).toString('utf8')).toBe('remote-bytes');
    expect(runCommandBuffer).toHaveBeenNthCalledWith(2, 'git', ['show', '@{u}:a/b.age'], '/vault');

    expect(Buffer.from((await adapter.readFileAtRevision('/vault', 'base', 'a/b.age'))!).toString('utf8')).toBe('base-bytes');
    expect(runCommand).toHaveBeenCalledWith('git', ['merge-base', 'HEAD', '@{u}'], '/vault');
    expect(runCommandBuffer).toHaveBeenNthCalledWith(3, 'git', ['show', 'abc123:a/b.age'], '/vault');

    expect(await adapter.readFileAtRevision('/vault', 'local', 'missing.age')).toBeNull();
    await expect(adapter.readFileAtRevision('/vault', 'local', '../secret')).rejects.toThrow(/traversal/i);
    await expect(adapter.readFileAtRevision('/vault', 'local', '/etc/passwd')).rejects.toThrow(/absolute/i);
  });
});
