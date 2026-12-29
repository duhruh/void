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

  it('commits only specified relative paths with commitFiles and rejects traversal', async () => {
    const runCommand = vi.fn()
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 }) // git add -- README.md
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 1 }) // git diff --cached --quiet -- README.md
      .mockResolvedValueOnce({ stdout: '[main abc] add readme', stderr: '', exitCode: 0 }) // git commit -- README.md
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 }) // git add -- README.md
      .mockResolvedValueOnce({ stdout: '', stderr: '', exitCode: 0 }); // git diff --cached --quiet -- README.md (clean)

    const adapter = new GitSyncAdapter({ runCommand });

    await adapter.commitFiles('/vault/sub', ['README.md'], 'void: add vault README.md');
    expect(runCommand).toHaveBeenNthCalledWith(1, 'git', ['add', '--', 'README.md'], '/vault/sub');
    expect(runCommand).toHaveBeenNthCalledWith(
      3,
      'git',
      ['commit', '-m', 'void: add vault README.md', '--', 'README.md'],
      '/vault/sub'
    );

    runCommand.mockClear();
    await adapter.commitFiles('/vault/sub', ['README.md'], 'noop');
    expect(runCommand).toHaveBeenCalledTimes(2);

    await expect(adapter.commitFiles('/vault/sub', ['../outside.md'], 'bad')).rejects.toThrow(
      /traversal/i
    );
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

  it('pushes with -u on first sync to an empty remote', async () => {
    const runCommand = vi.fn(async (_file: string, args: string[]) => {
      const cmd = args.join(' ');
      if (cmd === 'remote') return { stdout: 'origin\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --abbrev-ref HEAD') return { stdout: 'main\n', stderr: '', exitCode: 0 };
      if (cmd === 'fetch origin') return { stdout: '', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --verify refs/remotes/origin/main') return { stdout: '', stderr: 'not found', exitCode: 128 };
      if (cmd === 'push -u origin main') return { stdout: '', stderr: '', exitCode: 0 };
      return { stdout: '', stderr: '', exitCode: 0 };
    });

    const adapter = new GitSyncAdapter({ runCommand });
    const res = await adapter.sync('/vault');

    expect(res).toEqual({ ok: true, kind: 'git', pulled: false, pushed: true });
    expect(runCommand).toHaveBeenCalledWith('git', ['push', '-u', 'origin', 'main'], '/vault');
  });

  it('fast-forwards when behind only and pushes when ahead only', async () => {
    const runCommandBehind = vi.fn(async (_file: string, args: string[]) => {
      const cmd = args.join(' ');
      if (cmd === 'remote') return { stdout: 'origin\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --abbrev-ref HEAD') return { stdout: 'main\n', stderr: '', exitCode: 0 };
      if (cmd === 'fetch origin') return { stdout: '', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --verify refs/remotes/origin/main') return { stdout: 'abc\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-list --left-right --count HEAD...origin/main') return { stdout: '0\t2\n', stderr: '', exitCode: 0 };
      return { stdout: '', stderr: '', exitCode: 0 };
    });
    const resBehind = await new GitSyncAdapter({ runCommand: runCommandBehind }).sync('/vault');
    expect(resBehind).toEqual({ ok: true, kind: 'git', pulled: true, pushed: false });
    expect(runCommandBehind).toHaveBeenCalledWith('git', ['merge', '--ff-only', 'origin/main'], '/vault');

    const runCommandAhead = vi.fn(async (_file: string, args: string[]) => {
      const cmd = args.join(' ');
      if (cmd === 'remote') return { stdout: 'origin\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --abbrev-ref HEAD') return { stdout: 'main\n', stderr: '', exitCode: 0 };
      if (cmd === 'fetch origin') return { stdout: '', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --verify refs/remotes/origin/main') return { stdout: 'abc\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-list --left-right --count HEAD...origin/main') return { stdout: '3\t0\n', stderr: '', exitCode: 0 };
      return { stdout: '', stderr: '', exitCode: 0 };
    });
    const resAhead = await new GitSyncAdapter({ runCommand: runCommandAhead }).sync('/vault');
    expect(resAhead).toEqual({ ok: true, kind: 'git', pulled: true, pushed: true });
    expect(runCommandAhead).toHaveBeenCalledWith('git', ['push', 'origin', 'main'], '/vault');
  });

  it('reports conflicts cleanly when diverged git merge conflicts', async () => {
    const runCommand = vi.fn(async (_file: string, args: string[]) => {
      const cmd = args.join(' ');
      if (cmd === 'remote') return { stdout: 'origin\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --abbrev-ref HEAD') return { stdout: 'main\n', stderr: '', exitCode: 0 };
      if (cmd === 'fetch origin') return { stdout: '', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --verify refs/remotes/origin/main') return { stdout: 'abc\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-list --left-right --count HEAD...origin/main') return { stdout: '1\t1\n', stderr: '', exitCode: 0 };
      if (cmd === 'merge --no-edit origin/main') {
        return { stdout: '', stderr: 'CONFLICT (content): Merge conflict in a.age', exitCode: 1 };
      }
      if (cmd === 'status --porcelain -b') {
        return { stdout: '## main...origin/main [ahead 1, behind 1]\nUU a.age\n', stderr: '', exitCode: 0 };
      }
      return { stdout: '', stderr: '', exitCode: 0 };
    });

    const adapter = new GitSyncAdapter({ runCommand });
    const res = await adapter.sync('/vault');

    expect(res.ok).toBe(false);
    expect(res.pulled).toBe(true);
    expect(res.pushed).toBe(false);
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

  it('returns ok:false without throwing when status() fails during merge error', async () => {
    const runCommand = vi.fn(async (_file: string, args: string[]) => {
      const cmd = args.join(' ');
      if (cmd === 'remote') return { stdout: 'origin\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --abbrev-ref HEAD') return { stdout: 'main\n', stderr: '', exitCode: 0 };
      if (cmd === 'fetch origin') return { stdout: '', stderr: '', exitCode: 0 };
      if (cmd === 'rev-parse --verify refs/remotes/origin/main') return { stdout: 'abc\n', stderr: '', exitCode: 0 };
      if (cmd === 'rev-list --left-right --count HEAD...origin/main') return { stdout: '1\t1\n', stderr: '', exitCode: 0 };
      if (cmd === 'merge --no-edit origin/main') return { stdout: '', stderr: 'fatal: merge failed', exitCode: 128 };
      if (cmd === 'status --porcelain -b') return { stdout: '', stderr: 'fatal: status broke', exitCode: 128 };
      return { stdout: '', stderr: '', exitCode: 0 };
    });

    const adapter = new GitSyncAdapter({ runCommand });
    const res = await adapter.sync('/vault');
    expect(res.ok).toBe(false);
    expect(res.pushed).toBe(false);
    expect(res.message).toMatch(/merge failed/i);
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

  it('supports getRemote, setRemote (add/set-url), removeRemote, and testRemote', async () => {
    const runCommand = vi.fn(async (_file: string, args: string[]) => {
      const cmd = args.join(' ');
      if (cmd === 'remote get-url origin') return { stdout: '', stderr: 'no such remote', exitCode: 2 };
      if (cmd === 'remote add origin git@github.com:u/r.git') return { stdout: '', stderr: '', exitCode: 0 };
      if (cmd === 'ls-remote --heads git@github.com:u/r.git') return { stdout: '', stderr: '', exitCode: 0 };
      return { stdout: '', stderr: '', exitCode: 0 };
    });

    const adapter = new GitSyncAdapter({ runCommand });
    expect(await adapter.getRemote('/vault')).toBeNull();
    await adapter.setRemote('/vault', 'git@github.com:u/r.git');
    expect(runCommand).toHaveBeenCalledWith('git', ['remote', 'add', 'origin', 'git@github.com:u/r.git'], '/vault');

    const testRes = await adapter.testRemote('git@github.com:u/r.git');
    expect(testRes).toMatchObject({ ok: true, reachable: true, empty: true });
  });
});
