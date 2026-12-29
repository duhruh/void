import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VcsSyncError } from '../core/errors';
import type {
  SyncResult,
  TestRemoteResult,
  VcsInitOptions,
  VcsStatus,
  VcsSyncAdapter,
} from '../core/types';
import { buildGitSshCommand } from './sshKeyManager';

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
  runCommand: (
    file: string,
    args: string[],
    cwd: string,
    timeoutMs?: number,
    env?: NodeJS.ProcessEnv
  ) => Promise<VcsCommandResult>;
  runCommandBuffer?: (
    file: string,
    args: string[],
    cwd: string,
    timeoutMs?: number,
    env?: NodeJS.ProcessEnv
  ) => Promise<VcsBufferCommandResult>;
  existsSync: (targetPath: string) => boolean;
  mkdirSync?: (targetPath: string, options?: { recursive?: boolean }) => void;
  readdirSync?: (targetPath: string) => string[];
}

export interface GitSyncAdapterOptions {
  sshKeyPath?: string;
  env?: Record<string, string>;
}

const DEFAULT_VCS_TIMEOUT_MS = 30_000;
const MAX_VCS_BUFFER_BYTES = 50 * 1024 * 1024;

function buildChildEnv(extra?: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return {
    ...process.env,
    GIT_TERMINAL_PROMPT: '0',
    ...(extra || {}),
  };
}

export function createDefaultVcsRunner(): VcsAdapterDeps['runCommand'] {
  return (
    file: string,
    args: string[],
    cwd: string,
    timeoutMs = DEFAULT_VCS_TIMEOUT_MS,
    env?: NodeJS.ProcessEnv
  ) =>
    new Promise((resolve) => {
      execFile(
        file,
        args,
        { cwd, timeout: timeoutMs, windowsHide: true, env: buildChildEnv(env) },
        (err, stdout, stderr) => {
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
        }
      );
    });
}

export function createDefaultVcsBufferRunner(): NonNullable<VcsAdapterDeps['runCommandBuffer']> {
  return (
    file: string,
    args: string[],
    cwd: string,
    timeoutMs = DEFAULT_VCS_TIMEOUT_MS,
    env?: NodeJS.ProcessEnv
  ) =>
    new Promise((resolve) => {
      execFile(
        file,
        args,
        {
          cwd,
          timeout: timeoutMs,
          encoding: 'buffer',
          maxBuffer: MAX_VCS_BUFFER_BYTES,
          windowsHide: true,
          env: buildChildEnv(env),
        },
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
  private readonly extraEnv?: NodeJS.ProcessEnv;

  constructor(deps?: Partial<VcsAdapterDeps>, options?: GitSyncAdapterOptions) {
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
      mkdirSync: deps?.mkdirSync ?? ((targetPath, options) => fs.mkdirSync(targetPath, options)),
      readdirSync: deps?.readdirSync ?? fs.readdirSync,
    };

    const envEntries: NodeJS.ProcessEnv = {};
    if (options?.env) {
      Object.assign(envEntries, options.env);
    }
    if (options?.sshKeyPath) {
      envEntries.GIT_SSH_COMMAND = buildGitSshCommand(options.sshKeyPath);
    }
    this.extraEnv = Object.keys(envEntries).length > 0 ? envEntries : undefined;
  }

  private execGit(args: string[], cwd: string, timeoutMs?: number): Promise<VcsCommandResult> {
    if (this.extraEnv) {
      return this.deps.runCommand('git', args, cwd, timeoutMs, this.extraEnv);
    }
    return this.deps.runCommand('git', args, cwd);
  }

  private execGitBuffer(args: string[], cwd: string, timeoutMs?: number): Promise<VcsBufferCommandResult> {
    if (this.extraEnv) {
      return this.deps.runCommandBuffer!('git', args, cwd, timeoutMs, this.extraEnv);
    }
    return this.deps.runCommandBuffer!('git', args, cwd);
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
    const res = await this.execGit(args, repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(`git init failed: ${res.stderr.trim() || res.stdout.trim()}`, res.error);
    }
  }

  async commit(repoPath: string, message: string): Promise<void> {
    const addRes = await this.execGit(['add', '-A'], repoPath);
    if (addRes.exitCode !== 0) {
      throw new VcsSyncError(`git add failed: ${addRes.stderr.trim() || addRes.stdout.trim()}`, addRes.error);
    }

    const diffRes = await this.execGit(['diff', '--cached', '--quiet'], repoPath);
    if (diffRes.exitCode === 0) {
      // Nothing staged to commit
      return;
    }

    const commitRes = await this.execGit(['commit', '-m', message], repoPath);
    if (commitRes.exitCode !== 0) {
      throw new VcsSyncError(
        `git commit failed: ${commitRes.stderr.trim() || commitRes.stdout.trim()}`,
        commitRes.error
      );
    }
  }

  async commitFiles(repoPath: string, relativePaths: string[], message: string): Promise<void> {
    const normalized = relativePaths.map((p) => normalizeVcsRelativePath(p));
    if (normalized.length === 0) {
      return;
    }

    const addRes = await this.execGit(['add', '--', ...normalized], repoPath);
    if (addRes.exitCode !== 0) {
      throw new VcsSyncError(`git add failed: ${addRes.stderr.trim() || addRes.stdout.trim()}`, addRes.error);
    }

    const diffRes = await this.execGit(['diff', '--cached', '--quiet', '--', ...normalized], repoPath);
    if (diffRes.exitCode === 0) {
      // Nothing staged for the specified paths
      return;
    }

    const commitRes = await this.execGit(['commit', '-m', message, '--', ...normalized], repoPath);
    if (commitRes.exitCode !== 0) {
      throw new VcsSyncError(
        `git commit failed: ${commitRes.stderr.trim() || commitRes.stdout.trim()}`,
        commitRes.error
      );
    }
  }

  async getRemote(repoPath: string, remoteName = 'origin'): Promise<string | null> {
    const res = await this.execGit(['remote', 'get-url', remoteName], repoPath);
    if (res.exitCode !== 0) {
      return null;
    }
    const url = res.stdout.trim();
    return url || null;
  }

  async setRemote(repoPath: string, url: string, remoteName = 'origin'): Promise<void> {
    const existing = await this.getRemote(repoPath, remoteName);
    const args = existing
      ? ['remote', 'set-url', remoteName, url]
      : ['remote', 'add', remoteName, url];
    const res = await this.execGit(args, repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `git remote ${existing ? 'set-url' : 'add'} failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }
  }

  async removeRemote(repoPath: string, remoteName = 'origin'): Promise<void> {
    const existing = await this.getRemote(repoPath, remoteName);
    if (!existing) {
      return;
    }
    const res = await this.execGit(['remote', 'remove', remoteName], repoPath);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `git remote remove failed: ${res.stderr.trim() || res.stdout.trim()}`,
        res.error
      );
    }
  }

  async testRemote(url: string): Promise<TestRemoteResult> {
    const res = await this.execGit(['ls-remote', '--heads', url], os.tmpdir(), 20_000);
    if (res.exitCode !== 0) {
      return {
        ok: false,
        reachable: false,
        message: res.stderr.trim() || res.stdout.trim() || res.error?.message || 'Unable to reach remote repository.',
      };
    }
    const refs = res.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    return {
      ok: true,
      reachable: true,
      empty: refs.length === 0,
      refs,
      message:
        refs.length === 0
          ? 'Connected successfully (repository is currently empty).'
          : `Connected successfully (${refs.length} branch${refs.length === 1 ? '' : 'es'} found).`,
    };
  }

  async clone(url: string, targetPath: string): Promise<void> {
    const resolvedTarget = path.resolve(targetPath);
    const parentDir = path.dirname(resolvedTarget);
    this.deps.mkdirSync?.(parentDir, { recursive: true });
    const res = await this.execGit(['clone', url, resolvedTarget], parentDir, 60_000);
    if (res.exitCode !== 0) {
      throw new VcsSyncError(
        `git clone failed: ${res.stderr.trim() || res.stdout.trim() || res.error?.message}`,
        res.error
      );
    }
  }

  private async getCurrentBranch(repoPath: string): Promise<string> {
    const res = await this.execGit(['rev-parse', '--abbrev-ref', 'HEAD'], repoPath);
    const branch = res.exitCode === 0 ? res.stdout.trim() : '';
    if (!branch || branch === 'HEAD') {
      return 'main';
    }
    return branch;
  }

  async push(repoPath: string): Promise<SyncResult> {
    const branch = await this.getCurrentBranch(repoPath);
    const remoteRes = await this.execGit(['remote'], repoPath);
    const remotes = remoteRes.exitCode === 0
      ? remoteRes.stdout.split(/\r?\n/).map((r) => r.trim()).filter(Boolean)
      : [];
    if (remotes.length === 0) {
      return {
        ok: true,
        kind: 'git',
        pulled: false,
        pushed: false,
        message: 'No remote configured.',
      };
    }

    const pushRes = await this.execGit(['push', '-u', 'origin', branch], repoPath);
    if (pushRes.exitCode !== 0) {
      const pushDetail = pushRes.stderr.trim() || pushRes.stdout.trim();
      return {
        ok: false,
        kind: 'git',
        pulled: false,
        pushed: false,
        message: pushDetail || 'git push failed.',
      };
    }
    return {
      ok: true,
      kind: 'git',
      pulled: false,
      pushed: true,
    };
  }

  async sync(repoPath: string): Promise<SyncResult> {
    const remoteRes = await this.execGit(['remote'], repoPath);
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

    const branch = await this.getCurrentBranch(repoPath);

    // Fetch first so empty remotes and first pushes never fail in `git pull --rebase`.
    const fetchRes = await this.execGit(['fetch', 'origin'], repoPath);
    if (fetchRes.exitCode !== 0) {
      const fetchDetail = fetchRes.stderr.trim() || fetchRes.stdout.trim();
      return {
        ok: false,
        kind: 'git',
        pulled: false,
        pushed: false,
        message: fetchDetail || 'git fetch origin failed.',
      };
    }

    // Check if the remote branch already exists.
    const remoteRefRes = await this.execGit(
      ['rev-parse', '--verify', `refs/remotes/origin/${branch}`],
      repoPath
    );
    if (remoteRefRes.exitCode !== 0) {
      // Empty remote or brand-new local branch: push and set upstream tracking.
      const pushRes = await this.execGit(['push', '-u', 'origin', branch], repoPath);
      if (pushRes.exitCode !== 0) {
        return {
          ok: false,
          kind: 'git',
          pulled: false,
          pushed: false,
          message: pushRes.stderr.trim() || pushRes.stdout.trim() || 'git push failed.',
        };
      }
      return {
        ok: true,
        kind: 'git',
        pulled: false,
        pushed: true,
      };
    }

    // Ensure local branch tracks origin/<branch> so @{u} works for 3-way index merging.
    await this.execGit(['branch', `--set-upstream-to=origin/${branch}`, branch], repoPath);

    const countRes = await this.execGit(
      ['rev-list', '--left-right', '--count', `HEAD...origin/${branch}`],
      repoPath
    );
    let ahead = 0;
    let behind = 0;
    let haveCounts = false;
    if (countRes.exitCode === 0) {
      const parts = countRes.stdout.trim().split(/\s+/);
      if (parts.length === 2) {
        ahead = parseInt(parts[0], 10);
        behind = parseInt(parts[1], 10);
        haveCounts = Number.isFinite(ahead) && Number.isFinite(behind);
      }
    }

    if (haveCounts && ahead === 0 && behind === 0) {
      return {
        ok: true,
        kind: 'git',
        pulled: true,
        pushed: false,
        message: 'Already up to date.',
      };
    }

    if (haveCounts && behind === 0 && ahead > 0) {
      const pushRes = await this.execGit(['push', 'origin', branch], repoPath);
      if (pushRes.exitCode !== 0) {
        return {
          ok: false,
          kind: 'git',
          pulled: true,
          pushed: false,
          message: pushRes.stderr.trim() || pushRes.stdout.trim() || 'git push failed.',
        };
      }
      return { ok: true, kind: 'git', pulled: true, pushed: true };
    }

    if (haveCounts && ahead === 0 && behind > 0) {
      const ffRes = await this.execGit(['merge', '--ff-only', `origin/${branch}`], repoPath);
      if (ffRes.exitCode !== 0) {
        return {
          ok: false,
          kind: 'git',
          pulled: false,
          pushed: false,
          message: ffRes.stderr.trim() || ffRes.stdout.trim() || 'git merge --ff-only failed.',
        };
      }
      return { ok: true, kind: 'git', pulled: true, pushed: false };
    }

    // Diverged (or count unavailable): merge so HEAD (local), @{u} (remote), and merge-base (base)
    // remain intact for semantic 3-way encrypted index merging.
    const mergeRes = await this.execGit(['merge', '--no-edit', `origin/${branch}`], repoPath);
    if (mergeRes.exitCode !== 0) {
      const mergeDetail = mergeRes.stderr.trim() || mergeRes.stdout.trim();
      let currentStatus: VcsStatus | null = null;
      try {
        currentStatus = await this.status(repoPath);
      } catch {
        currentStatus = null;
      }
      const conflictMentioned = /conflict/i.test(mergeDetail);
      if (currentStatus?.hasConflicts || conflictMentioned) {
        return {
          ok: false,
          kind: 'git',
          pulled: true,
          pushed: false,
          conflicts: currentStatus?.modifiedFiles ?? [],
          message: mergeDetail || 'Merge conflicts detected during git merge.',
        };
      }
      return {
        ok: false,
        kind: 'git',
        pulled: false,
        pushed: false,
        message: mergeDetail || 'git merge failed.',
      };
    }

    const pushRes = await this.execGit(['push', 'origin', branch], repoPath);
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
    const res = await this.execGit(['status', '--porcelain', '-b'], repoPath);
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
      const baseRes = await this.execGit(['merge-base', 'HEAD', '@{u}'], repoPath);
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

    const showRes = await this.execGitBuffer(['show', `${gitRev}:${posixPath}`], repoPath);
    if (isSpawnMissingBinaryError(showRes.error)) {
      throw new VcsSyncError(`git executable not found: ${showRes.error?.message}`, showRes.error);
    }
    if (showRes.exitCode !== 0) {
      return null;
    }
    return new Uint8Array(showRes.stdout);
  }
}
