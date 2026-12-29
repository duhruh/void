import * as fs from 'fs';
import * as path from 'path';
import { VcsSyncError } from '../core/errors';
import type {
  SyncResult,
  TestRemoteResult,
  VcsInitOptions,
  VcsStatus,
  VcsSyncAdapter,
} from '../core/types';
import {
  GitSyncAdapter,
  createDefaultVcsBufferRunner,
  createDefaultVcsRunner,
  findAncestorMarker,
  isSpawnMissingBinaryError,
  normalizeVcsRelativePath,
  type VcsAdapterDeps,
  type VcsCommandResult,
} from './gitSyncAdapter';
import { buildGitSshCommand } from './sshKeyManager';

function parseJjStatus(repoPath: string, stdout: string, stderr: string): VcsStatus {
  const combined = `${stdout}\n${stderr}`;
  const lines = stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const modifiedFiles: string[] = [];
  let hasConflicts = /unresolved conflicts/i.test(combined);
  let explicitlyClean = false;

  for (const line of lines) {
    if (/^The working copy (has no changes|is clean)/i.test(line)) {
      explicitlyClean = true;
      continue;
    }

    const statusMatch = /^([MADRC])\s+(.+)$/.exec(line);
    if (statusMatch) {
      const code = statusMatch[1];
      let filePath = statusMatch[2].trim();
      if (/\(conflict\)/i.test(filePath)) {
        hasConflicts = true;
        filePath = filePath.replace(/\s*\(conflict\)\s*$/i, '').trim();
      }
      if (code === 'C') {
        hasConflicts = true;
      }
      if (filePath) {
        modifiedFiles.push(filePath);
      }
    }
  }

  let inConflictSection = false;
  for (const rawLine of combined.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (/unresolved conflicts at these paths/i.test(line)) {
      inConflictSection = true;
      hasConflicts = true;
      continue;
    }
    if (inConflictSection) {
      const conflictLineMatch = /^(\S+)\s+\d+-sided conflict/i.exec(line);
      if (conflictLineMatch) {
        const conflictPath = conflictLineMatch[1].trim();
        if (conflictPath && !modifiedFiles.includes(conflictPath)) {
          modifiedFiles.push(conflictPath);
        }
        hasConflicts = true;
        continue;
      }
      if (!/^Hint:/i.test(line)) {
        inConflictSection = false;
      }
    }
  }

  return {
    kind: 'jj',
    repoPath,
    clean: !hasConflicts && (explicitlyClean || modifiedFiles.length === 0),
    modifiedFiles,
    hasConflicts,
    ...(stdout.trim() ? { detail: stdout.trim() } : {}),
  };
}

export interface JjSyncAdapterOptions {
  defaultBranch?: string;
  sshKeyPath?: string;
  env?: Record<string, string>;
}

/**
 * VcsSyncAdapter implementation backed by the system `jj` (Jujutsu) binary.
 * Always passes `--no-pager` and argument arrays to `execFile`.
 */
export class JjSyncAdapter implements VcsSyncAdapter {
  readonly kind = 'jj' as const;
  private readonly deps: VcsAdapterDeps;
  private readonly sshKeyPath?: string;
  private readonly extraEnv?: NodeJS.ProcessEnv;
  private defaultBranch: string;

  constructor(deps?: Partial<VcsAdapterDeps>, options?: JjSyncAdapterOptions) {
    const runCommand = deps?.runCommand ?? createDefaultVcsRunner();
    const runCommandBuffer =
      deps?.runCommandBuffer ??
      (deps?.runCommand
        ? async (file, args, cwd, timeoutMs, env) => {
            const res = await runCommand(file, args, cwd, timeoutMs, env);
            return {
              ...res,
              stdout: Buffer.from(res.stdout, 'utf8'),
            };
          }
        : createDefaultVcsBufferRunner());

    this.deps = {
      runCommand,
      runCommandBuffer,
      existsSync: deps?.existsSync ?? fs.existsSync,
      mkdirSync: deps?.mkdirSync ?? ((targetPath, opts) => fs.mkdirSync(targetPath, opts)),
      readdirSync: deps?.readdirSync ?? fs.readdirSync,
    };
    this.defaultBranch = options?.defaultBranch || 'main';
    this.sshKeyPath = options?.sshKeyPath;

    const envEntries: NodeJS.ProcessEnv = {};
    if (options?.env) {
      Object.assign(envEntries, options.env);
    }
    if (options?.sshKeyPath) {
      envEntries.GIT_SSH_COMMAND = buildGitSshCommand(options.sshKeyPath);
    }
    this.extraEnv = Object.keys(envEntries).length > 0 ? envEntries : undefined;
  }

  private execJj(
    args: string[],
    cwd: string,
    opts?: { useGitSubprocess?: boolean; timeoutMs?: number }
  ): Promise<VcsCommandResult> {
    const finalArgs =
      opts?.useGitSubprocess && this.sshKeyPath
        ? ['--config', 'git.subprocess=true', ...args]
        : args;
    if (this.extraEnv) {
      return this.deps.runCommand('jj', finalArgs, cwd, opts?.timeoutMs, this.extraEnv);
    }
    return this.deps.runCommand('jj', finalArgs, cwd);
  }

  private async revsetCommitIds(repoPath: string, revset: string): Promise<string[] | null> {
    const res = await this.execJj(
      ['--no-pager', 'log', '--no-graph', '-r', revset, '-T', 'commit_id ++ "\\n"'],
      repoPath
    );
    if (res.exitCode !== 0) {
      return null;
    }
    return res.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  async detect(repoPath: string): Promise<boolean> {
    return findAncestorMarker(repoPath, '.jj', this.deps.existsSync) !== null;
  }

  async init(repoPath: string, options?: VcsInitOptions): Promise<void> {
    if (options?.defaultBranch) {
      this.defaultBranch = options.defaultBranch;
    }
    this.deps.mkdirSync?.(repoPath, { recursive: true });
    const res = await this.execJj(['git', 'init'], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj git init failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }
  }

  async commit(repoPath: string, message: string): Promise<void> {
    const currentStatus = await this.status(repoPath);
    if (currentStatus.clean && !currentStatus.hasConflicts) {
      return;
    }

    const res = await this.execJj(['--no-pager', 'commit', '-m', message], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj commit failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }

    const bookmarkRes = await this.execJj(
      ['--no-pager', 'bookmark', 'set', this.defaultBranch, '-r', '@-'],
      repoPath
    );
    if (bookmarkRes.exitCode !== 0) {
      throw new VcsSyncError(
        `jj bookmark set failed: ${bookmarkRes.stderr.trim() || bookmarkRes.stdout.trim()}`,
        bookmarkRes.error
      );
    }
  }

  async commitFiles(repoPath: string, relativePaths: string[], message: string): Promise<void> {
    const normalized = relativePaths.map((p) => normalizeVcsRelativePath(p));
    if (normalized.length === 0) {
      return;
    }

    const diffRes = await this.execJj(
      ['--no-pager', 'diff', '--name-only', ...normalized],
      repoPath
    );
    if (diffRes.exitCode !== 0) {
      throw new VcsSyncError(
        `jj diff failed: ${diffRes.stderr.trim() || diffRes.stdout.trim()}`,
        diffRes.error
      );
    }
    if (!diffRes.stdout.trim()) {
      return;
    }

    const res = await this.execJj(['--no-pager', 'commit', '-m', message, ...normalized], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj commit failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }

    const bookmarkRes = await this.execJj(
      ['--no-pager', 'bookmark', 'set', this.defaultBranch, '-r', '@-'],
      repoPath
    );
    if (bookmarkRes.exitCode !== 0) {
      throw new VcsSyncError(
        `jj bookmark set failed: ${bookmarkRes.stderr.trim() || bookmarkRes.stdout.trim()}`,
        bookmarkRes.error
      );
    }
  }

  async getRemote(repoPath: string, remoteName = 'origin'): Promise<string | null> {
    const res = await this.execJj(['--no-pager', 'git', 'remote', 'list'], repoPath);
    if (res.exitCode !== 0) {
      return null;
    }
    for (const line of res.stdout.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const parts = trimmed.split(/\s+/);
      if (parts[0] === remoteName && parts[1]) {
        return parts.slice(1).join(' ');
      }
    }
    return null;
  }

  async setRemote(repoPath: string, url: string, remoteName = 'origin'): Promise<void> {
    const existing = await this.getRemote(repoPath, remoteName);
    const args = existing
      ? ['--no-pager', 'git', 'remote', 'set-url', remoteName, url]
      : ['--no-pager', 'git', 'remote', 'add', remoteName, url];
    const res = await this.execJj(args, repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj git remote ${existing ? 'set-url' : 'add'} failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }
  }

  async removeRemote(repoPath: string, remoteName = 'origin'): Promise<void> {
    const existing = await this.getRemote(repoPath, remoteName);
    if (!existing) {
      return;
    }
    const res = await this.execJj(['--no-pager', 'git', 'remote', 'remove', remoteName], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj git remote remove failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }
  }

  async testRemote(url: string): Promise<TestRemoteResult> {
    const gitAdapter = new GitSyncAdapter(this.deps, {
      ...(this.sshKeyPath ? { sshKeyPath: this.sshKeyPath } : {}),
    });
    return gitAdapter.testRemote(url);
  }

  async clone(url: string, targetPath: string): Promise<void> {
    const resolvedTarget = path.resolve(targetPath);
    const parentDir = path.dirname(resolvedTarget);
    this.deps.mkdirSync?.(parentDir, { recursive: true });
    const res = await this.execJj(
      ['--no-pager', 'git', 'clone', '--colocate', url, resolvedTarget],
      parentDir,
      { useGitSubprocess: true, timeoutMs: 60_000 }
    );
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj git clone failed: ${res.stderr.trim() || res.stdout.trim() || res.error?.message}`,
        res.error
      );
    }
  }

  async push(repoPath: string): Promise<SyncResult> {
    let pushRes = await this.execJj(
      ['--no-pager', 'git', 'push', '--bookmark', this.defaultBranch],
      repoPath,
      { useGitSubprocess: true }
    );
    let pushDetail = [pushRes.stdout.trim(), pushRes.stderr.trim()].filter(Boolean).join('\n');

    // Support older jj versions that still require --allow-new for first push.
    if (pushRes.exitCode !== 0 && /--allow-new/i.test(pushDetail)) {
      pushRes = await this.execJj(
        ['--no-pager', 'git', 'push', '--bookmark', this.defaultBranch, '--allow-new'],
        repoPath,
        { useGitSubprocess: true }
      );
      pushDetail = [pushRes.stdout.trim(), pushRes.stderr.trim()].filter(Boolean).join('\n');
    }

    if (pushRes.exitCode !== 0) {
      if (/conflict/i.test(pushDetail)) {
        return {
          ok: false,
          kind: 'jj',
          pulled: true,
          pushed: false,
          message: pushDetail,
        };
      }
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: pushDetail || 'jj git push failed.',
      };
    }

    if (/Aborting/i.test(pushDetail)) {
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: pushDetail,
      };
    }

    if (/Nothing changed/i.test(pushDetail) || /\bWarning\b/i.test(pushDetail)) {
      return {
        ok: true,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: pushDetail,
      };
    }

    return {
      ok: true,
      kind: 'jj',
      pulled: true,
      pushed: true,
    };
  }

  async sync(repoPath: string): Promise<SyncResult> {
    const remoteRes = await this.execJj(['--no-pager', 'git', 'remote', 'list'], repoPath);
    if (remoteRes.exitCode !== 0) {
      return {
        ok: false,
        kind: 'jj',
        pulled: false,
        pushed: false,
        message: remoteRes.stderr.trim() || remoteRes.stdout.trim() || 'Failed to inspect jj remotes.',
      };
    }

    const remotes = remoteRes.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (remotes.length === 0) {
      return {
        ok: true,
        kind: 'jj',
        pulled: false,
        pushed: false,
        message: 'No remote configured.',
      };
    }

    // Commit any dirty working-copy changes before fetching/merging (unless already in conflict).
    const preStatus = await this.status(repoPath).catch(() => null);
    if (preStatus && !preStatus.clean && !preStatus.hasConflicts) {
      await this.commit(repoPath, 'void: sync local changes');
    }

    const fetchRes = await this.execJj(['--no-pager', 'git', 'fetch'], repoPath, {
      useGitSubprocess: true,
    });
    if (fetchRes.exitCode !== 0) {
      return {
        ok: false,
        kind: 'jj',
        pulled: false,
        pushed: false,
        message: fetchRes.stderr.trim() || fetchRes.stdout.trim() || 'jj git fetch failed.',
      };
    }

    let currentStatus: VcsStatus;
    try {
      currentStatus = await this.status(repoPath);
    } catch (err: any) {
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: err?.message || 'jj status failed after fetch.',
      };
    }

    if (currentStatus.hasConflicts) {
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        conflicts: currentStatus.modifiedFiles,
        message: 'Unresolved conflicts detected after jj git fetch.',
      };
    }

    const branch = this.defaultBranch;
    const remoteRef = `${branch}@origin`;

    const remoteIds = await this.revsetCommitIds(repoPath, remoteRef);
    const localBranchRes = await this.execJj(
      ['--no-pager', 'log', '--no-graph', '-r', branch, '-T', 'commit_id ++ "\\n"'],
      repoPath
    );
    const localBookmarkConflicted =
      localBranchRes.exitCode !== 0 && /conflicted/i.test(localBranchRes.stderr);
    const localBranchIds =
      localBranchRes.exitCode === 0
        ? localBranchRes.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)
        : localBookmarkConflicted
          ? await this.revsetCommitIds(repoPath, `bookmarks(exact:"${branch}") ~ ${remoteRef}`)
          : null;

    // Fallback to parent of clean working copy if conflicted bookmark lookup returned empty.
    let localIds = localBranchIds;
    if (localBookmarkConflicted && (!localIds || localIds.length === 0)) {
      localIds = await this.revsetCommitIds(repoPath, '@-');
    }

    // If mock/older runner doesn't return revset output, fall back to direct push.
    if (remoteIds === null && localIds === null) {
      return this.push(repoPath);
    }

    const hasRemote = Boolean(remoteIds && remoteIds.length > 0);
    const hasLocal = Boolean(localIds && localIds.length > 0);
    const localRev = hasLocal ? localIds![0] : branch;
    const remoteRev = hasRemote ? remoteIds![0] : remoteRef;

    // Empty remote (first push).
    if (!hasRemote) {
      if (!hasLocal) {
        return {
          ok: true,
          kind: 'jj',
          pulled: true,
          pushed: false,
          message: 'No local commits to push yet.',
        };
      }
      return this.push(repoPath);
    }

    // Remote has commits, local bookmark doesn't exist yet -> fast-forward to remote.
    if (!hasLocal) {
      const setRes = await this.execJj(
        ['--no-pager', 'bookmark', 'set', branch, '-r', remoteRev],
        repoPath
      );
      if (setRes.exitCode !== 0) {
        return {
          ok: false,
          kind: 'jj',
          pulled: true,
          pushed: false,
          message: setRes.stderr.trim() || setRes.stdout.trim() || 'jj bookmark set failed.',
        };
      }
      await this.execJj(['--no-pager', 'new', branch], repoPath);
      return { ok: true, kind: 'jj', pulled: true, pushed: false };
    }

    const aheadIds = (await this.revsetCommitIds(repoPath, `${remoteRev}..${localRev}`)) ?? [];
    const behindIds = (await this.revsetCommitIds(repoPath, `${localRev}..${remoteRev}`)) ?? [];

    // Already up to date on the bookmark — check whether `jj git fetch` auto-fast-forwarded
    // the tracked bookmark past `@-` without moving the working copy `@`.
    if (aheadIds.length === 0 && behindIds.length === 0) {
      const parentIds = await this.revsetCommitIds(repoPath, '@-');
      if (parentIds && parentIds.length > 0 && !parentIds.includes(remoteRev)) {
        const wcAhead = (await this.revsetCommitIds(repoPath, `${remoteRev}..@-`)) ?? [];
        if (wcAhead.length === 0) {
          const newRes = await this.execJj(['--no-pager', 'new', branch], repoPath);
          if (newRes.exitCode !== 0) {
            return {
              ok: false,
              kind: 'jj',
              pulled: true,
              pushed: false,
              message: newRes.stderr.trim() || newRes.stdout.trim() || 'jj new failed.',
            };
          }
          return { ok: true, kind: 'jj', pulled: true, pushed: false };
        }
      }
      return {
        ok: true,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: 'Already up to date.',
      };
    }

    // Ahead only -> push.
    if (behindIds.length === 0 && aheadIds.length > 0) {
      return this.push(repoPath);
    }

    // Behind only -> fast-forward bookmark and materialize remote files in `@`.
    if (aheadIds.length === 0 && behindIds.length > 0) {
      const setRes = await this.execJj(
        ['--no-pager', 'bookmark', 'set', branch, '-r', remoteRev],
        repoPath
      );
      if (setRes.exitCode !== 0) {
        return {
          ok: false,
          kind: 'jj',
          pulled: true,
          pushed: false,
          message: setRes.stderr.trim() || setRes.stdout.trim() || 'jj bookmark set failed.',
        };
      }
      const newRes = await this.execJj(['--no-pager', 'new', branch], repoPath);
      if (newRes.exitCode !== 0) {
        return {
          ok: false,
          kind: 'jj',
          pulled: true,
          pushed: false,
          message: newRes.stderr.trim() || newRes.stdout.trim() || 'jj new failed.',
        };
      }
      return { ok: true, kind: 'jj', pulled: true, pushed: false };
    }

    // Diverged: create merge working copy on top of both localRev and remoteRev.
    // Non-conflicting remote entries/*.age and blobs/*.age materialize cleanly into `@`, while
    // `localRev`, `remoteRev`, and `heads(::localRev & ::remoteRev)` stay intact for 3-way index merge.
    const mergeRes = await this.execJj(
      ['--no-pager', 'new', localRev, remoteRev, '-m', 'void: sync merge'],
      repoPath
    );
    if (mergeRes.exitCode !== 0) {
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: mergeRes.stderr.trim() || mergeRes.stdout.trim() || 'jj merge failed.',
      };
    }

    const postMergeStatus = await this.status(repoPath);
    if (postMergeStatus.hasConflicts) {
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        conflicts: postMergeStatus.modifiedFiles,
        message: 'Unresolved conflicts detected after merging remote changes.',
      };
    }

    // Clean merge (no conflicts): finalize merge commit, move bookmark, and push.
    const commitRes = await this.execJj(['--no-pager', 'commit', '-m', 'void: sync merge'], repoPath);
    if (commitRes.exitCode !== 0) {
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: commitRes.stderr.trim() || commitRes.stdout.trim() || 'jj commit failed.',
      };
    }
    const setRes = await this.execJj(
      ['--no-pager', 'bookmark', 'set', branch, '-r', '@-'],
      repoPath
    );
    if (setRes.exitCode !== 0) {
      return {
        ok: false,
        kind: 'jj',
        pulled: true,
        pushed: false,
        message: setRes.stderr.trim() || setRes.stdout.trim() || 'jj bookmark set failed.',
      };
    }
    return this.push(repoPath);
  }

  async status(repoPath: string): Promise<VcsStatus> {
    const res = await this.execJj(['--no-pager', 'status'], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj status failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }
    return parseJjStatus(repoPath, res.stdout, res.stderr);
  }

  async readFileAtRevision(
    repoPath: string,
    revision: 'base' | 'local' | 'remote',
    relativePath: string
  ): Promise<Uint8Array | null> {
    const posixPath = normalizeVcsRelativePath(relativePath);
    const branch = this.defaultBranch;
    const remoteRef = `${branch}@origin`;
    const localInMerge = `heads(parents(@) ~ ${remoteRef})`;
    const candidates: string[] =
      revision === 'local'
        ? [branch, localInMerge, '@']
        : revision === 'remote'
          ? [remoteRef]
          : [
              `heads(::${branch} & ::${remoteRef})`,
              `heads(::(${localInMerge}) & ::${remoteRef})`,
              `heads(::@ & ::${remoteRef})`,
            ];

    for (const revset of candidates) {
      const res = await this.execJjBuffer(
        ['--no-pager', 'file', 'show', '-r', revset, posixPath],
        repoPath
      );
      if (isSpawnMissingBinaryError(res.error)) {
        throw new VcsSyncError(`jj executable not found: ${res.error?.message}`, res.error);
      }
      if (res.exitCode === 0) {
        return new Uint8Array(res.stdout);
      }
    }
    return null;
  }

  private execJjBuffer(args: string[], cwd: string) {
    if (this.extraEnv) {
      return this.deps.runCommandBuffer!('jj', args, cwd, undefined, this.extraEnv);
    }
    return this.deps.runCommandBuffer!('jj', args, cwd);
  }
}
