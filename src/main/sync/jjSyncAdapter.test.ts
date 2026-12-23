import * as path from 'path';
import { describe, it, expect, vi } from 'vitest';
import { JjSyncAdapter } from './jjSyncAdapter';

describe('JjSyncAdapter', () => {
  it('detects .jj at repoPath or ancestor directory', async () => {
    const markerDir = path.resolve('/jj-vault');
    const adapter = new JjSyncAdapter({
      existsSync: (p) => p === path.join(markerDir, '.jj'),
    });

    expect(await adapter.detect(path.join(markerDir, 'sub', 'dir'))).toBe(true);
    expect(await adapter.detect(markerDir)).toBe(true);
    expect(await adapter.detect(path.resolve('/other'))).toBe(false);
  });

  it('creates directory before init, skips empty commits, and advances bookmark on commit', async () => {
    const order: string[] = [];
    const mkdirSync = vi.fn(() => { order.push('mkdir'); });
    const runCommand = vi.fn()
      .mockImplementationOnce(async () => {
        order.push('jj-init');
        return { stdout: '', stderr: '', exitCode: 0 };
      })
      // First commit: dirty -> commit + bookmark set
      .mockResolvedValueOnce({ stdout: 'Working copy changes:\nA secret.age\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 })
      // Second commit: clean -> skip commit
      .mockResolvedValueOnce({ stdout: 'The working copy is clean\n', stderr: '', exitCode: 0 });

    const adapter = new JjSyncAdapter({ runCommand, mkdirSync });

    await adapter.init('/jj-vault', { defaultBranch: 'trunk' });
    expect(mkdirSync).toHaveBeenCalledWith('/jj-vault', { recursive: true });
    expect(order).toEqual(['mkdir', 'jj-init']);
    expect(runCommand).toHaveBeenNthCalledWith(1, 'jj', ['git', 'init'], '/jj-vault');

    await adapter.commit('/jj-vault', 'feat: add secret');
    expect(runCommand).toHaveBeenNthCalledWith(
      3,
      'jj',
      ['--no-pager', 'commit', '-m', 'feat: add secret'],
      '/jj-vault'
    );
    expect(runCommand).toHaveBeenNthCalledWith(
      4,
      'jj',
      ['--no-pager', 'bookmark', 'set', 'trunk', '-r', '@-'],
      '/jj-vault'
    );

    runCommand.mockClear();
    await adapter.commit('/jj-vault', 'noop');
    expect(runCommand).toHaveBeenCalledTimes(1);
    expect(runCommand).toHaveBeenCalledWith('jj', ['--no-pager', 'status'], '/jj-vault');
  });

  it('handles sync gracefully when no remote is configured', async () => {
    const runCommand = vi.fn().mockResolvedValue({ stdout: '', stderr: '', exitCode: 0 });
    const adapter = new JjSyncAdapter({ runCommand });

    const res = await adapter.sync('/jj-vault');
    expect(res).toEqual({
      ok: true,
      kind: 'jj',
      pulled: false,
      pushed: false,
      message: 'No remote configured.',
    });
  });

  it('fetches, verifies no conflicts, and pushes when remote exists', async () => {
    const runCommand = vi.fn()
      .mockResolvedValueOnce({ stdout: 'origin git@github.com:u/r.git\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: 'The working copy has no changes.\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 });

    const adapter = new JjSyncAdapter({ runCommand });
    const res = await adapter.sync('/jj-vault');

    expect(res).toEqual({ ok: true, kind: 'jj', pulled: true, pushed: true });
    expect(runCommand).toHaveBeenNthCalledWith(2, 'jj', ['--no-pager', 'git', 'fetch'], '/jj-vault');
    expect(runCommand).toHaveBeenNthCalledWith(
      4,
      'jj',
      ['--no-pager', 'git', 'push', '--bookmark', 'main'],
      '/jj-vault'
    );
  });

  it('reports pushed:false on Nothing changed, Warning, or Aborting from jj git push', async () => {
    const runCase = async (stdout: string, stderr: string) => {
      const runCommand = vi.fn()
        .mockResolvedValueOnce({ stdout: 'origin git@github.com:u/r.git\n', stderr: '', exitCode: 0 })
        .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 })
        .mockResolvedValueOnce({ stdout: 'The working copy is clean\n', stderr: '', exitCode: 0 })
        .mockResolvedValueOnce({ stdout, stderr, exitCode: 0 });
      const adapter = new JjSyncAdapter({ runCommand });
      return adapter.sync('/jj-vault');
    };

    const noop = await runCase('', 'Nothing changed.\n');
    expect(noop).toMatchObject({ ok: true, pulled: true, pushed: false });

    const warned = await runCase('', 'Warning: No matching bookmarks to push.\n');
    expect(warned).toMatchObject({ ok: true, pulled: true, pushed: false });

    const aborted = await runCase('', 'Aborting push.\n');
    expect(aborted).toMatchObject({ ok: false, pulled: true, pushed: false });
  });

  it('reads files at local, remote, and base revisions and rejects traversal', async () => {
    const runCommandBuffer = vi.fn()
      .mockResolvedValueOnce({ stdout: Buffer.from([9, 8, 7]), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.from('remote-jj'), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.from('base-jj'), stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: Buffer.alloc(0), stderr: 'No such path', exitCode: 1 });

    const adapter = new JjSyncAdapter({ runCommandBuffer });

    expect(Array.from((await adapter.readFileAtRevision('/jj-vault', 'local', 'a/b.age'))!)).toEqual([9, 8, 7]);
    expect(runCommandBuffer).toHaveBeenNthCalledWith(
      1,
      'jj',
      ['--no-pager', 'file', 'show', '-r', '@', 'a/b.age'],
      '/jj-vault'
    );

    expect(Buffer.from((await adapter.readFileAtRevision('/jj-vault', 'remote', 'a/b.age'))!).toString('utf8')).toBe('remote-jj');
    expect(runCommandBuffer).toHaveBeenNthCalledWith(
      2,
      'jj',
      ['--no-pager', 'file', 'show', '-r', 'main@origin', 'a/b.age'],
      '/jj-vault'
    );

    expect(Buffer.from((await adapter.readFileAtRevision('/jj-vault', 'base', 'a/b.age'))!).toString('utf8')).toBe('base-jj');
    expect(runCommandBuffer).toHaveBeenNthCalledWith(
      3,
      'jj',
      ['--no-pager', 'file', 'show', '-r', 'heads(::@ & ::main@origin)', 'a/b.age'],
      '/jj-vault'
    );

    expect(await adapter.readFileAtRevision('/jj-vault', 'local', 'missing.age')).toBeNull();
    await expect(adapter.readFileAtRevision('/jj-vault', 'local', '../secret')).rejects.toThrow(/traversal/i);
  });

  it('detects conflicts after fetch and skips push', async () => {
    const runCommand = vi.fn()
      .mockResolvedValueOnce({ stdout: 'origin git@github.com:u/r.git\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({
        stdout: 'Working copy changes:\nM secret.age (conflict)\n',
        stderr: 'Warning: There are unresolved conflicts at these paths:\n',
        exitCode: 0,
      });

    const adapter = new JjSyncAdapter({ runCommand });
    const res = await adapter.sync('/jj-vault');

    expect(res.ok).toBe(false);
    expect(res.pulled).toBe(true);
    expect(res.pushed).toBe(false);
    expect(res.conflicts).toEqual(['secret.age']);
    expect(runCommand).toHaveBeenCalledTimes(3);
  });

  it('parses clean and modified jj status outputs', async () => {
    const runCommand = vi.fn()
      .mockResolvedValueOnce({ stdout: 'The working copy is clean\n', stderr: '', exitCode: 0 })
      .mockResolvedValueOnce({
        stdout: 'Working copy changes:\nA new.age\nM existing.age\n',
        stderr: '',
        exitCode: 0,
      });

    const adapter = new JjSyncAdapter({ runCommand });
    expect(await adapter.status('/jj-vault')).toMatchObject({
      kind: 'jj',
      clean: true,
      modifiedFiles: [],
      hasConflicts: false,
    });

    expect(await adapter.status('/jj-vault')).toMatchObject({
      kind: 'jj',
      clean: false,
      modifiedFiles: ['new.age', 'existing.age'],
      hasConflicts: false,
    });
  });
});
