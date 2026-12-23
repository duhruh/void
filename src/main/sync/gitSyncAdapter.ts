import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { VcsSyncError } from '../core/errors';
import type { SyncResult, VcsInitOptions, VcsStatus, VcsSyncAdapter } from '../core/types';

export interface VcsCommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  error?: Error;
}

export interface VcsBufferCommandResult {
  stdout: Buffer;
  stderr: string;
  exitCode: number;
  error?: Error;
}

export interface VcsAdapterDeps {
  runCommand: (file: string, args: string[], cwd: string, timeoutMs?: number) => Promise<VcsCommandResult>;
  runCommandBuffer?: (
    file: string,
    args: string[],
    cwd: string,
    timeoutMs?: number
  ) => Promise<VcsBufferCommandResult>;
  existsSync: (targetPath: string) => boolean;
  mkdirSync?: (targetPath: string, options?: { recursive?: boolean }) => void;
  readdirSync?: (targetPath: string) => string[];
}

const DEFAULT_VCS_TIMEOUT_MS = 30_000;
const MAX_VCS_BUFFER_BYTES = 50 * 1024 * 1024;

export function createDefaultVcsRunner(): VcsAdapterDeps['runCommand'] {
  return (file: string, args: string[], cwd: string, timeoutMs = DEFAULT_VCS_TIMEOUT_MS) =>
    new Promise((resolve) => {
      execFile(file, args, { cwd, timeout: timeoutMs }, (err, stdout, stderr) => {
        const exitCode =
          err && typeof (err as NodeJS.ErrnoException & { code?: number | string }).code === 'number'
            ? ((err as { code: number }).code as number)
            : err
              ? 1
              : 0;
        resolve({
          stdout: stdout || '',
          stderr: stderr || '',
          exitCode,
          ...(err ? { error: err } : {}),
        });
      });
    });
}

export function createDefaultVcsBufferRunner(): NonNullable<VcsAdapterDeps['runCommandBuffer']> {
  return (file: string, args: string[], cwd: string, timeoutMs = DEFAULT_VCS_TIMEOUT_MS) =>
    new Promise((resolve) => {
      execFile(
        file,
        args,
        { cwd, timeout: timeoutMs, encoding: 'buffer', maxBuffer: MAX_VCS_BUFFER_BYTES },
        (err, stdout, stderr) => {
          const exitCode =
            err && typeof (err as NodeJS.ErrnoException & { code?: number | string }).code === 'number'
              ? ((err as { code: number }).code as number)
              : err
                ? 1
                : 0;
          resolve({
            stdout: Buffer.isBuffer(stdout) ? stdout : Buffer.from(stdout || ''),
            stderr: Buffer.isBuffer(stderr) ? stderr.toString('utf8') : String(stderr || ''),
            exitCode,
            ...(err ? { error: err } : {}),
          });
        }
      );
    });
}

export function normalizeVcsRelativePath(relativePath: string): string {
  if (typeof relativePath !== 'string') {
    throw new VcsSyncError('Invalid relative path: expected string.');
  }
  if (relativePath.includes('\0')) {
    throw new VcsSyncError(`Invalid relative path (null byte): ${relativePath}`);
  }
  const trimmed = relativePath.trim();
  if (!trimmed) {
    throw new VcsSyncError('Invalid relative path: path cannot be empty.');
  }
  if (
    path.isAbsolute(trimmed) ||
    path.win32.isAbsolute(trimmed) ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('\\')
  ) {
    throw new VcsSyncError(`Absolute paths are not allowed: ${relativePath}`);
  }
  const posix = trimmed.replace(/\\/g, '/').replace(/^\.\//, '');
  const segments = posix.split('/');
  if (segments.some((segment) => segment.length === 0 || segment === '.' || segment === '..')) {
    throw new VcsSyncError(`Path traversal detected in relative path: ${relativePath}`);
  }
  return segments.join('/');
}

export function isSpawnMissingBinaryError(err?: Error): boolean {
  return Boolean(err && (err as NodeJS.ErrnoException).code === 'ENOENT');
}

export function findAncestorMarker(
  startPath: string,
  marker: string,
  existsSync: (targetPath: string) => boolean = fs.existsSync
): string | null {
  let current = path.resolve(startPath);
  while (true) {
    if (existsSync(path.join(current, marker))) {
      return current;
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

const CONFLICT_CODES = new Set(['UU', 'AA', 'DD', 'AU', 'UA', 'DU', 'UD']);

function parseGitStatusPorcelain(repoPath: string, output: string): VcsStatus {
  const lines = output.split(/\r?\n/).filter((l) => l.length > 0);
  let branch: string | undefined;
  let ahead: number | undefined;
  let behind: number | undefined;
  const modifiedFiles: string[] = [];
  let hasConflicts = false;

  for (const line of lines) {
    if (line.startsWith('## ')) {
      const header = line.slice(3).trim();
      const aheadMatch = /\bahead\s+(\d+)/.exec(header);
      const behindMatch = /\bbehind\s+(\d+)/.exec(header);
      if (aheadMatch) ahead = parseInt(aheadMatch[1], 10);
      if (behindMatch) behind = parseInt(behindMatch[1], 10);
      const branchPart = header
        .replace(/^No commits yet on\s+/i, '')
        .split('...')[0]
        .replace(/\s+\[.*\]$/, '')
        .trim();
      if (branchPart && !branchPart.startsWith('HEAD')) {
        branch = branchPart;
      }
      continue;
    }

    if (line.length >= 3) {
      const xy = line.slice(0, 2);
      const filePart = line.slice(3).trim();
      if (filePart) {
        modifiedFiles.push(filePart);
      }
      if (CONFLICT_CODES.has(xy)) {
        hasConflicts = true;
      }
    }
  }

  return {
    kind: 'git',
    repoPath,
    ...(branch !== undefined ? { branch } : {}),
    clean: modifiedFiles.length === 0,
    ...(ahead !== undefined ? { ahead } : {}),
    ...(behind !== undefined ? { behind } : {}),
    modifiedFiles,
    hasConflicts,
  };
}

/**
 * VcsSyncAdapter implementation backed by the system `git` binary.
 * Always passes argument arrays to `execFile` (never shell string interpolation).
 */
export class GitSyncAdapter implements VcsSyncAdapter {
  readonly kind = 'git' as const;
  private readonly deps: VcsAdapterDeps;

  constructor(deps?: Partial<VcsAdapterDeps>) {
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
      mkdirSync: deps?.mkdirSync ?? ((targetPath, options) => fs.mkdirSync(targetPath, options)),
      readdirSync: deps?.readdirSync ?? fs.readdirSync,
    };
  }

  async detect(repoPath: string): Promise<boolean> {
    return findAncestorMarker(repoPath, '.git', this.deps.existsSync) !== null;
  }

  async init(repoPath: string, options?: VcsInitOptions): Promise<void> {
    this.deps.mkdirSync?.(repoPath, { recursive: true });
    const args = ['init'];
    if (options?.defaultBranch) {
      args.push('-b', options.defaultBranch);
    }
    const res = await this.deps.runCommand('git', args, repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(`git init failed: ${res.stderr.trim() || res.stdout.trim()}`, res.error);
    }
  }

  async commit(repoPath: string, message: string): Promise<void> {
    const addRes = await this.deps.runCommand('git', ['add', '-A'], repoPath);
    if (addRes.exitCode !== 0) {
      throw new VcsSyncError(`git add failed: ${addRes.stderr.trim() || addRes.stdout.trim()}`, addRes.error);
    }

    const diffRes = await this.deps.runCommand('git', ['diff', '--cached', '--quiet'], repoPath);
    if (diffRes.exitCode === 0) {
      // Nothing staged to commit
      return;
    }

    const commitRes = await this.deps.runCommand('git', ['commit', '-m', message], repoPath);
    if (commitRes.exitCode !== 0) {
      throw new VcsSyncError(
        `git commit failed: ${commitRes.stderr.trim() || commitRes.stdout.trim()}`,
        commitRes.error
      );
    }
  }

  async sync(repoPath: string): Promise<SyncResult> {
    const remoteRes = await this.deps.runCommand('git', ['remote'], repoPath);
    if (remoteRes.exitCode !== 0) {
      return {
        ok: false,
        kind: 'git',
        pulled: false,
        pushed: false,
        message: remoteRes.stderr.trim() || remoteRes.stdout.trim() || 'Failed to inspect git remotes.',
      };
    }

    const remotes = remoteRes.stdout
      .split(/\r?\n/)
      .map((r) => r.trim())
      .filter(Boolean);
    if (remotes.length === 0) {
      return {
        ok: true,
        kind: 'git',
        pulled: false,
        pushed: false,
        message: 'No remote configured.',
      };
    }

    const pullRes = await this.deps.runCommand('git', ['pull', '--rebase'], repoPath);
    if (pullRes.exitCode !== 0) {
      const pullDetail = pullRes.stderr.trim() || pullRes.stdout.trim();
      let currentStatus: VcsStatus | null = null;
      try {
        currentStatus = await this.status(repoPath);
      } catch {
        currentStatus = null;
      }
      const rebaseInProgress =
        this.deps.existsSync(path.join(repoPath, '.git', 'rebase-merge')) ||
        this.deps.existsSync(path.join(repoPath, '.git', 'rebase-apply'));
      const rebaseNote = rebaseInProgress ? ' (repository left in rebase-in-progress state)' : '';
      const conflictMentioned = /conflict/i.test(pullDetail);
      if (currentStatus?.hasConflicts || conflictMentioned) {
        return {
          ok: false,
          kind: 'git',
          pulled: false,
          pushed: false,
          conflicts: currentStatus?.modifiedFiles ?? [],
          message:
            (pullDetail || 'Merge conflicts detected during git pull --rebase.') + rebaseNote,
        };
      }
      return {
        ok: false,
        kind: 'git',
        pulled: false,
        pushed: false,
        message: (pullDetail || 'git pull --rebase failed.') + rebaseNote,
      };
    }

    const pushRes = await this.deps.runCommand('git', ['push'], repoPath);
    if (pushRes.exitCode !== 0) {
      const pushDetail = pushRes.stderr.trim() || pushRes.stdout.trim();
      return {
        ok: false,
        kind: 'git',
        pulled: true,
        pushed: false,
        message: pushDetail || 'git push failed.',
      };
    }

    return {
      ok: true,
      kind: 'git',
      pulled: true,
      pushed: true,
    };
  }

  async status(repoPath: string): Promise<VcsStatus> {
    const res = await this.deps.runCommand('git', ['status', '--porcelain', '-b'], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `git status failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }
    return parseGitStatusPorcelain(repoPath, res.stdout);
  }

  async readFileAtRevision(
    repoPath: string,
    revision: 'base' | 'local' | 'remote',
    relativePath: string
  ): Promise<Uint8Array | null> {
    const posixPath = normalizeVcsRelativePath(relativePath);
    let gitRev: string;

    if (revision === 'local') {
      gitRev = 'HEAD';
    } else if (revision === 'remote') {
      gitRev = '@{u}';
    } else {
      const baseRes = await this.deps.runCommand('git', ['merge-base', 'HEAD', '@{u}'], repoPath);
      if (isSpawnMissingBinaryError(baseRes.error)) {
        throw new VcsSyncError(`git executable not found: ${baseRes.error?.message}`, baseRes.error);
      }
      if (baseRes.exitCode !== 0) {
        return null;
      }
      gitRev = baseRes.stdout.trim();
      if (!gitRev) {
        return null;
      }
    }

    const showRes = await this.deps.runCommandBuffer!('git', ['show', `${gitRev}:${posixPath}`], repoPath);
    if (isSpawnMissingBinaryError(showRes.error)) {
      throw new VcsSyncError(`git executable not found: ${showRes.error?.message}`, showRes.error);
    }
    if (showRes.exitCode !== 0) {
      return null;
    }
    return new Uint8Array(showRes.stdout);
  }
}
