import * as fs from 'fs';
import * as path from 'path';
import type { VcsKind, VcsSyncAdapter } from '../core/types';
import {
  createDefaultVcsRunner,
  GitSyncAdapter,
  type VcsAdapterDeps,
} from './gitSyncAdapter';
import { JjSyncAdapter } from './jjSyncAdapter';

export { GitSyncAdapter, JjSyncAdapter };
export type { VcsAdapterDeps, VcsBufferCommandResult, VcsCommandResult } from './gitSyncAdapter';

export interface CreateVcsSyncAdapterOptions {
  preferredVcs?: VcsKind;
  repoPath?: string;
  allowAncestorDetection?: boolean;
  sshKeyPath?: string;
  deps?: Partial<VcsAdapterDeps>;
}

export interface DetectVcsAdapterOptions {
  allowAncestorDetection?: boolean;
}

/**
 * Probe whether Jujutsu (`jj`) is installed and executable on PATH.
 */
export async function isJjInstalled(deps?: Partial<VcsAdapterDeps>): Promise<boolean> {
  const runCommand = deps?.runCommand ?? createDefaultVcsRunner();
  try {
    const res = await runCommand('jj', ['--version'], process.cwd(), 5_000);
    return res.exitCode === 0 && !res.error;
  } catch {
    return false;
  }
}

function shouldWalkAncestors(
  repoPath: string,
  deps: Partial<VcsAdapterDeps> | undefined,
  options?: DetectVcsAdapterOptions
): boolean {
  if (options?.allowAncestorDetection === true) {
    return true;
  }
  if (options?.allowAncestorDetection === false) {
    return false;
  }
  const existsSync = deps?.existsSync ?? fs.existsSync;
  const readdirSync = deps?.readdirSync ?? fs.readdirSync;
  const resolved = path.resolve(repoPath);
  if (!existsSync(resolved)) {
    return false;
  }
  try {
    return readdirSync(resolved).length > 0;
  } catch {
    return false;
  }
}

/**
 * Auto-detect the VCS managing an existing repository path.
 * Checks `.jj/` first (supports both colocated and non-colocated jj repos), then `.git/`.
 * Avoids walking upward into unrelated parent repositories when `repoPath` does not exist
 * or is empty unless `allowAncestorDetection: true` is passed.
 */
export async function detectVcsAdapter(
  repoPath: string,
  deps?: Partial<VcsAdapterDeps>,
  options?: DetectVcsAdapterOptions & { sshKeyPath?: string }
): Promise<VcsSyncAdapter | null> {
  const existsSync = deps?.existsSync ?? fs.existsSync;
  const resolved = path.resolve(repoPath);
  const adapterOpts = options?.sshKeyPath ? { sshKeyPath: options.sshKeyPath } : undefined;

  // Always check the exact target directory first.
  if (existsSync(path.join(resolved, '.jj'))) {
    return new JjSyncAdapter(deps, adapterOpts);
  }
  if (existsSync(path.join(resolved, '.git'))) {
    return new GitSyncAdapter(deps, adapterOpts);
  }

  if (!shouldWalkAncestors(resolved, deps, options)) {
    return null;
  }

  const jjAdapter = new JjSyncAdapter(deps, adapterOpts);
  if (await jjAdapter.detect(repoPath)) {
    return jjAdapter;
  }

  const gitAdapter = new GitSyncAdapter(deps, adapterOpts);
  if (await gitAdapter.detect(repoPath)) {
    return gitAdapter;
  }

  return null;
}

/**
 * Create the appropriate VcsSyncAdapter:
 * 1. If `repoPath` is provided and already contains `.jj/` or `.git/` (or has entries inside
 *    an ancestor repo / `allowAncestorDetection: true`), returns the matching adapter.
 * 2. If `preferredVcs` is explicitly provided, honors that choice.
 * 3. For new repositories with no preference, defaults to `jj` when installed and falls back to `git`.
 */
export async function createVcsSyncAdapter(
  options: CreateVcsSyncAdapterOptions = {}
): Promise<VcsSyncAdapter> {
  const adapterOpts = options.sshKeyPath ? { sshKeyPath: options.sshKeyPath } : undefined;
  if (options.repoPath) {
    const detected = await detectVcsAdapter(options.repoPath, options.deps, {
      allowAncestorDetection: options.allowAncestorDetection,
      sshKeyPath: options.sshKeyPath,
    });
    if (detected) {
      return detected;
    }
  }

  if (options.preferredVcs === 'git') {
    return new GitSyncAdapter(options.deps, adapterOpts);
  }
  if (options.preferredVcs === 'jj') {
    return new JjSyncAdapter(options.deps, adapterOpts);
  }

  if (await isJjInstalled(options.deps)) {
    return new JjSyncAdapter(options.deps, adapterOpts);
  }
  return new GitSyncAdapter(options.deps, adapterOpts);
}
