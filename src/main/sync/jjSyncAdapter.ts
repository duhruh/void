import * as fs from 'fs';
import { VcsSyncError } from '../core/errors';
import type { SyncResult, VcsInitOptions, VcsStatus, VcsSyncAdapter } from '../core/types';
import {
  createDefaultVcsBufferRunner,
  createDefaultVcsRunner,
  findAncestorMarker,
  isSpawnMissingBinaryError,
  normalizeVcsRelativePath,
  type VcsAdapterDeps,
} from './gitSyncAdapter';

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

  return {
    kind: 'jj',
    repoPath,
    clean: explicitlyClean || (modifiedFiles.length === 0 && !hasConflicts),
    modifiedFiles,
    hasConflicts,
    ...(stdout.trim() ? { detail: stdout.trim() } : {}),
  };
}

export interface JjSyncAdapterOptions {
  defaultBranch?: string;
}

/**
 * VcsSyncAdapter implementation backed by the system `jj` (Jujutsu) binary.
 * Always passes `--no-pager` and argument arrays to `execFile`.
 */
export class JjSyncAdapter implements VcsSyncAdapter {
  readonly kind = 'jj' as const;
  private readonly deps: VcsAdapterDeps;
  private defaultBranch: string;

  constructor(deps?: Partial<VcsAdapterDeps>, options?: JjSyncAdapterOptions) {
    const runCommand = deps?.runCommand ?? createDefaultVcsRunner();
    const runCommandBuffer =
      deps?.runCommandBuffer ??
      (deps?.runCommand
        ? async (file, args, cwd, timeoutMs) => {
            const res = await runCommand(file, args, cwd, timeoutMs);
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
  }

  async detect(repoPath: string): Promise<boolean> {
    return findAncestorMarker(repoPath, '.jj', this.deps.existsSync) !== null;
  }

  async init(repoPath: string, options?: VcsInitOptions): Promise<void> {
    if (options?.defaultBranch) {
      this.defaultBranch = options.defaultBranch;
    }
    this.deps.mkdirSync?.(repoPath, { recursive: true });
    const res = await this.deps.runCommand('jj', ['git', 'init'], repoPath);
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

    const res = await this.deps.runCommand('jj', ['--no-pager', 'commit', '-m', message], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `jj commit failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }

    const bookmarkRes = await this.deps.runCommand(
      'jj',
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

  async sync(repoPath: string): Promise<SyncResult> {
    const remoteRes = await this.deps.runCommand('jj', ['--no-pager', 'git', 'remote', 'list'], repoPath);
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

    const fetchRes = await this.deps.runCommand('jj', ['--no-pager', 'git', 'fetch'], repoPath);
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

    const pushRes = await this.deps.runCommand(
      'jj',
      ['--no-pager', 'git', 'push', '--bookmark', this.defaultBranch],
      repoPath
    );
    const pushDetail = [pushRes.stdout.trim(), pushRes.stderr.trim()].filter(Boolean).join('\n');

    if (pushRes.exitCode !== 0) {
      if (/conflict/i.test(pushDetail)) {
        return {
          ok: false,
          kind: 'jj',
          pulled: true,
          pushed: false,
          conflicts: currentStatus.modifiedFiles,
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

  async status(repoPath: string): Promise<VcsStatus> {
    const res = await this.deps.runCommand('jj', ['--no-pager', 'status'], repoPath);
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
    let revset: string;
    if (revision === 'local') {
      revset = '@';
    } else if (revision === 'remote') {
      revset = `${this.defaultBranch}@origin`;
    } else {
      revset = `heads(::@ & ::${this.defaultBranch}@origin)`;
    }

    const res = await this.deps.runCommandBuffer!(
      'jj',
      ['--no-pager', 'file', 'show', '-r', revset, posixPath],
      repoPath
    );
    if (isSpawnMissingBinaryError(res.error)) {
      throw new VcsSyncError(`jj executable not found: ${res.error?.message}`, res.error);
    }
    if (res.exitCode !== 0) {
      return null;
    }
    return new Uint8Array(res.stdout);
  }
}
