import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type {
  AddGitHubDeployKeyResult,
  GhCliStatus,
  GitHubRepoRef,
  SshKeyInfo,
} from '../core/types';

export interface SshCommandResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  error?: Error;
}

export interface SshKeyManagerDeps {
  runCommand: (
    file: string,
    args: string[],
    options?: { cwd?: string; timeoutMs?: number }
  ) => Promise<SshCommandResult>;
  existsSync: (p: string) => boolean;
  readFileSync: (p: string, encoding: BufferEncoding) => string;
  mkdirSync: (p: string, opts: fs.MakeDirectoryOptions) => void;
  chmodSync: (p: string, mode: number) => void;
  unlinkSync: (p: string) => void;
  platform: NodeJS.Platform;
  username: () => string;
}

function createDefaultRunner(): SshKeyManagerDeps['runCommand'] {
  return (file, args, options) =>
    new Promise((resolve) => {
      execFile(
        file,
        args,
        {
          cwd: options?.cwd,
          timeout: options?.timeoutMs ?? 15_000,
          windowsHide: true,
          encoding: 'utf8',
        },
        (err, stdout, stderr) => {
          const exitCode =
            err && typeof (err as NodeJS.ErrnoException & { code?: number | string }).code === 'number'
              ? ((err as { code: number }).code as number)
              : err
                ? 1
                : 0;
          resolve({
            stdout: typeof stdout === 'string' ? stdout : '',
            stderr: typeof stderr === 'string' ? stderr : '',
            exitCode,
            ...(err ? { error: err } : {}),
          });
        }
      );
    });
}

function getDefaultUsername(): string {
  return process.env.USERNAME || process.env.USER || '';
}

function createDeps(overrides?: Partial<SshKeyManagerDeps>): SshKeyManagerDeps {
  return {
    runCommand: overrides?.runCommand ?? createDefaultRunner(),
    existsSync: overrides?.existsSync ?? fs.existsSync,
    readFileSync: overrides?.readFileSync ?? fs.readFileSync,
    mkdirSync: overrides?.mkdirSync ?? ((p, opts) => { fs.mkdirSync(p, opts); }),
    chmodSync: overrides?.chmodSync ?? fs.chmodSync,
    unlinkSync: overrides?.unlinkSync ?? fs.unlinkSync,
    platform: overrides?.platform ?? process.platform,
    username: overrides?.username ?? getDefaultUsername,
  };
}

export function sanitizeSshKeyId(rawKeyId: string): string {
  const cleaned = String(rawKeyId || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  if (!cleaned) {
    throw new Error('Invalid SSH key identifier.');
  }
  return cleaned;
}

export function validateSshKeyPathForCommand(keyPath: string): string {
  if (typeof keyPath !== 'string' || keyPath.trim().length === 0) {
    throw new Error('SSH key path must be a non-empty string.');
  }
  if (/[\r\n\0;|&`$"]/.test(keyPath)) {
    throw new Error('SSH key path contains unsafe characters.');
  }
  return keyPath.trim();
}

/**
 * Build a safe `GIT_SSH_COMMAND` string that pins OpenSSH to the exact
 * Void-managed private key without touching the user's `~/.ssh/config`.
 */
export function buildGitSshCommand(keyPath: string): string {
  const validated = validateSshKeyPathForCommand(keyPath);
  const posixPath = validated.replace(/\\/g, '/');
  return `ssh -i "${posixPath}" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=accept-new`;
}

/**
 * Parse a GitHub SSH or HTTPS remote URL into owner/repo/deploy-key metadata.
 * Returns `null` for non-GitHub remotes.
 */
export function parseGitHubRemote(remoteUrl: string): GitHubRepoRef | null {
  if (typeof remoteUrl !== 'string') return null;
  const trimmed = remoteUrl.trim();
  if (!trimmed) return null;

  const patterns = [
    /^git@github\.com:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i,
    /^ssh:\/\/(?:git@)?github\.com(?::\d+)?\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i,
    /^https?:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/i,
  ];

  for (const re of patterns) {
    const match = re.exec(trimmed);
    if (match) {
      const owner = match[1];
      const repo = match[2];
      return {
        owner,
        repo,
        sshUrl: `git@github.com:${owner}/${repo}.git`,
        deployKeysUrl: `https://github.com/${owner}/${repo}/settings/keys/new`,
      };
    }
  }
  return null;
}

/**
 * Derive a clean vault alias from a remote Git URL (e.g. `git@github.com:u/my-vault.git` -> `my-vault`).
 */
export function deriveAliasFromRemoteUrl(remoteUrl: string): string {
  const trimmed = String(remoteUrl || '').trim().replace(/\/+$/, '');
  if (!trimmed) return 'vault';
  const lastSegment = trimmed.split(/[/:]/).filter(Boolean).pop() || 'vault';
  const withoutGit = lastSegment.replace(/\.git$/i, '');
  const slug = withoutGit
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return slug || 'vault';
}

/**
 * Validate a remote repository URL and forbid embedded HTTP(S) credentials or control chars.
 */
export function validateRemoteUrl(remoteUrl: string): string {
  if (typeof remoteUrl !== 'string') {
    throw new Error('Remote repository URL is required.');
  }
  if (/[\r\n\0]/.test(remoteUrl)) {
    throw new Error('Remote repository URL contains invalid control characters.');
  }
  const trimmed = remoteUrl.trim();
  if (!trimmed) {
    throw new Error('Remote repository URL is required.');
  }
  if (trimmed.startsWith('-')) {
    throw new Error('Remote repository URL must not start with "-".');
  }
  if (/^https?:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error('Invalid HTTP(S) repository URL.');
    }
    if (parsed.username || parsed.password) {
      throw new Error(
        'Embedded credentials in HTTPS URLs are not allowed. Use SSH with a Void-managed deploy key instead.'
      );
    }
  }
  return trimmed;
}

export function getVoidSshDir(userDataDir: string): string {
  return path.join(userDataDir, 'ssh');
}

export function getVaultSshKeyPaths(
  userDataDir: string,
  keyId: string
): { safeKeyId: string; sshDir: string; keyPath: string; publicKeyPath: string } {
  const safeKeyId = sanitizeSshKeyId(keyId);
  const sshDir = getVoidSshDir(userDataDir);
  const keyPath = path.join(sshDir, `${safeKeyId}_ed25519`);
  return {
    safeKeyId,
    sshDir,
    keyPath,
    publicKeyPath: `${keyPath}.pub`,
  };
}

async function lockDownPrivateKeyPermissions(
  keyPath: string,
  deps: SshKeyManagerDeps
): Promise<void> {
  if (deps.platform === 'win32') {
    const user = deps.username();
    if (!user) return;
    // OpenSSH on Windows requires the private key to be readable only by the owning user.
    await deps.runCommand('icacls', [
      keyPath,
      '/inheritance:r',
      '/grant:r',
      `${user}:(R,W)`,
    ]).catch(() => {});
  } else {
    try {
      deps.chmodSync(keyPath, 0o600);
    } catch {
      // Best-effort permission tightening
    }
  }
}

async function readFingerprint(
  publicKeyPath: string,
  deps: SshKeyManagerDeps
): Promise<string> {
  const res = await deps.runCommand('ssh-keygen', ['-lf', publicKeyPath], { timeoutMs: 5_000 });
  if (res.exitCode !== 0) {
    return '';
  }
  const match = /(SHA256:[A-Za-z0-9+/=]+)/.exec(res.stdout);
  return match ? match[1] : res.stdout.trim();
}

export interface EnsureVaultSshKeyOptions {
  userDataDir: string;
  keyId: string;
  label?: string;
  forceRegenerate?: boolean;
}

/**
 * Ensure an isolated per-vault Ed25519 SSH keypair exists inside `<userData>/ssh/`.
 * Never touches the user's personal `~/.ssh/id_*` or `~/.ssh/config`.
 */
export async function ensureVaultSshKey(
  options: EnsureVaultSshKeyOptions,
  overrides?: Partial<SshKeyManagerDeps>
): Promise<SshKeyInfo> {
  const deps = createDeps(overrides);
  const { safeKeyId, sshDir, keyPath, publicKeyPath } = getVaultSshKeyPaths(
    options.userDataDir,
    options.keyId
  );

  deps.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
  if (deps.platform !== 'win32') {
    try {
      deps.chmodSync(sshDir, 0o700);
    } catch {
      // Ignore if filesystem does not support POSIX mode bits
    }
  }

  let created = false;
  if (options.forceRegenerate) {
    for (const p of [keyPath, publicKeyPath]) {
      if (deps.existsSync(p)) {
        try {
          deps.unlinkSync(p);
        } catch {
          // Will be overwritten or fail loudly in ssh-keygen
        }
      }
    }
  }

  if (!deps.existsSync(keyPath) || !deps.existsSync(publicKeyPath)) {
    // Clean up orphaned half-pair if only one file exists.
    for (const p of [keyPath, publicKeyPath]) {
      if (deps.existsSync(p)) {
        try {
          deps.unlinkSync(p);
        } catch {
          // ignore
        }
      }
    }
    const comment = (options.label || `void-vault-${safeKeyId}`).replace(/[\r\n]+/g, ' ').trim();
    const res = await deps.runCommand(
      'ssh-keygen',
      ['-t', 'ed25519', '-N', '', '-C', comment, '-f', keyPath],
      { timeoutMs: 15_000 }
    );
    if (res.exitCode !== 0) {
      throw new Error(
        `Failed to generate Ed25519 SSH key: ${res.stderr.trim() || res.stdout.trim() || res.error?.message || 'ssh-keygen failed'}`
      );
    }
    created = true;
    await lockDownPrivateKeyPermissions(keyPath, deps);
  }

  const publicKey = deps.readFileSync(publicKeyPath, 'utf8').trim();
  const fingerprint = await readFingerprint(publicKeyPath, deps);

  return {
    keyId: safeKeyId,
    keyPath,
    publicKeyPath,
    publicKey,
    fingerprint,
    algorithm: 'ed25519',
    created,
  };
}

/**
 * Inspect whether the GitHub CLI (`gh`) is installed and authenticated.
 */
export async function checkGhCliStatus(
  overrides?: Partial<SshKeyManagerDeps>
): Promise<GhCliStatus> {
  const deps = createDeps(overrides);
  const versionRes = await deps.runCommand('gh', ['--version'], { timeoutMs: 5_000 });
  if (versionRes.exitCode !== 0) {
    return { available: false, authenticated: false };
  }

  const authRes = await deps.runCommand('gh', ['auth', 'status', '--hostname', 'github.com'], {
    timeoutMs: 5_000,
  });
  const combined = `${authRes.stdout}\n${authRes.stderr}`;
  if (authRes.exitCode !== 0) {
    return { available: true, authenticated: false };
  }
  const userMatch = /Logged in to github\.com account\s+([^\s(]+)/i.exec(combined);
  return {
    available: true,
    authenticated: true,
    ...(userMatch ? { username: userMatch[1] } : {}),
  };
}

export interface AddGitHubDeployKeyOptions {
  remoteUrl: string;
  publicKeyPath: string;
  title?: string;
}

/**
 * Register a vault's public Ed25519 key as a GitHub **repo deploy key** with
 * write access scoped strictly to that single repository (via `gh` CLI).
 */
export async function addGitHubDeployKeyViaGh(
  options: AddGitHubDeployKeyOptions,
  overrides?: Partial<SshKeyManagerDeps>
): Promise<AddGitHubDeployKeyResult> {
  const deps = createDeps(overrides);
  const repo = parseGitHubRemote(options.remoteUrl);
  if (!repo) {
    return {
      ok: false,
      message: 'Remote URL is not a GitHub repository. Copy the public key and add it in your Git provider settings.',
    };
  }
  if (!deps.existsSync(options.publicKeyPath)) {
    return {
      ok: false,
      message: 'SSH public key file not found. Generate the key first.',
      deployKeysUrl: repo.deployKeysUrl,
    };
  }

  const title = (options.title || `Void Vault Sync (${repo.repo})`).replace(/[\r\n]+/g, ' ').trim();
  const res = await deps.runCommand(
    'gh',
    [
      'repo',
      'deploy-key',
      'add',
      options.publicKeyPath,
      '-R',
      `${repo.owner}/${repo.repo}`,
      '--title',
      title,
      '--allow-write',
    ],
    { timeoutMs: 20_000 }
  );

  if (res.exitCode === 0) {
    return {
      ok: true,
      message: `Added write-access deploy key to ${repo.owner}/${repo.repo}.`,
      deployKeysUrl: repo.deployKeysUrl,
    };
  }

  const detail = `${res.stderr}\n${res.stdout}`.trim();
  if (/key is already in use/i.test(detail)) {
    return {
      ok: false,
      alreadyExists: true,
      message:
        'This SSH key is already registered on GitHub (either on this repo or another repository). Regenerate a unique key for this repo or test the connection if it is already added here.',
      deployKeysUrl: repo.deployKeysUrl,
    };
  }

  return {
    ok: false,
    message: detail || 'Failed to add deploy key via gh CLI.',
    deployKeysUrl: repo.deployKeysUrl,
  };
}
