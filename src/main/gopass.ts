import { spawn } from 'child_process';
import * as path from 'path';
import type { MoveOperation, MoveBatchResult } from './core/types';
import { buildTotpUri, parseTotpInput } from './totp';

export type { MoveOperation, MoveBatchResult };

export interface SecretData {
  password: string;
  metadata: Record<string, string>;
  rawBody: string;
  totpUri?: string;
}

let configuredGopassPath = 'gopass';

export function setGopassPath(exePath: string) {
  configuredGopassPath = exePath;
}

export function getGopassPath(): string {
  return configuredGopassPath;
}

/**
 * Execute gopass process and return output
 */
export function executeGopass(
  args: string[],
  stdinData?: string,
  envOverrides?: Record<string, string>
): Promise<string> {
  return new Promise((resolve, reject) => {
    const processPath = getGopassPath();
    // Force non-interactive by setting env variables; never mutate global process.env.
    const env = {
      ...process.env,
      ...(envOverrides || {}),
      GOPASS_NO_COLOR: 'true',
      GOPASS_NON_INTERACTIVE: 'true',
    };
    const child = spawn(processPath, args, { env });

    let stdout = '';
    let stderr = '';

    if (stdinData && child.stdin) {
      child.stdin.write(stdinData);
      child.stdin.end();
    }

    child.stdout.on('data', (data) => {
      stdout += data.toString();
    });

    child.stderr.on('data', (data) => {
      stderr += data.toString();
    });

    child.on('close', (code) => {
      if (code === 0) {
        resolve(stdout);
      } else {
        reject(new Error(`gopass exited with code ${code}. Error: ${stderr.trim() || stdout.trim()}`));
      }
    });

    child.on('error', (err) => {
      reject(err);
    });
  });
}

/**
 * Lists all secrets flat
 */
export async function listSecrets(envOverrides?: Record<string, string>): Promise<string[]> {
  try {
    const output = await executeGopass(['list', '--flat'], undefined, envOverrides);
    return output
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(line => line.length > 0);
  } catch (err) {
    console.error('Error listing secrets:', err);
    throw err;
  }
}

/**
 * Parse the raw secret output from gopass
 */
export function parseSecret(rawOutput: string): SecretData {
  const lines = rawOutput.split(/\r?\n/);
  const password = lines[0] || '';
  const metadata: Record<string, string> = {};
  const remainingLines: string[] = [];
  let totpUri: string | undefined;

  for (let i = 1; i < lines.length; i++) {
    const line = lines[i];
    if (!line) continue;

    const trimmed = line.trim();
    const lower = trimmed.toLowerCase();

    // Capture canonical bare otpauth://totp/... or steam://... lines without mangling them as metadata
    if (lower.startsWith('otpauth://totp/') || lower.startsWith('steam://')) {
      if (!totpUri) {
        try {
          totpUri = buildTotpUri(parseTotpInput(trimmed));
          continue;
        } catch {
          // Leave unparseable lines in rawBody so user data is never lost
        }
      }
      remainingLines.push(line);
      continue;
    }

    // Do NOT split URI scheme lines (e.g. https://..., otpauth://hotp/...) on ":" as metadata
    if (/^[a-zA-Z][a-zA-Z0-9+.\-]*:\/\//.test(trimmed)) {
      remainingLines.push(line);
      continue;
    }

    // Check if line matches "key: value" pattern
    const colonIndex = line.indexOf(':');
    if (colonIndex > 0 && colonIndex < line.length - 1) {
      const key = line.substring(0, colonIndex).trim();
      const value = line.substring(colonIndex + 1).trim();
      // Ensure key looks like a valid variable name (no spaces, alphanumeric/dash/underscore)
      if (/^[a-zA-Z0-9_\-]+$/.test(key)) {
        metadata[key] = value;
        continue;
      }
    }
    remainingLines.push(line);
  }

  // Recover legacy mangled "otpauth: //totp/..." or "totp:" / "otp:" metadata entries
  if (!totpUri) {
    for (const key of Object.keys(metadata)) {
      const keyLower = key.toLowerCase();
      const val = (metadata[key] || '').trim();
      if (!val) continue;

      if (keyLower === 'otpauth' && val.toLowerCase().startsWith('//totp/')) {
        try {
          totpUri = buildTotpUri(parseTotpInput(`otpauth:${val}`));
          delete metadata[key];
          break;
        } catch {
          continue;
        }
      }

      if (keyLower === 'totp' || keyLower === 'otp') {
        if (val.toLowerCase().startsWith('otpauth://hotp/')) continue;
        try {
          totpUri = buildTotpUri(parseTotpInput(val));
          delete metadata[key];
          break;
        } catch {
          continue;
        }
      }
    }
  }

  const result: SecretData = {
    password,
    metadata,
    rawBody: remainingLines.join('\n')
  };
  if (totpUri) {
    result.totpUri = totpUri;
  }
  return result;
}

/**
 * Retrieves a single secret
 */
export async function showSecret(
  secretPath: string,
  envOverrides?: Record<string, string>
): Promise<SecretData> {
  try {
    // Use --unsafe/--force to get actual password content without prompting
    const output = await executeGopass(['show', '--unsafe', '--noparsing', secretPath], undefined, envOverrides);
    return parseSecret(output);
  } catch (err: any) {
    const errMsg = err.message || '';
    const isBinaryError = errMsg.toLowerCase().includes('binary') || 
                          errMsg.toLowerCase().includes('fscopy') || 
                          errMsg.toLowerCase().includes('cat');
    
    const ext = path.extname(secretPath).toLowerCase();
    const mimeByExt: Record<string, string> = {
      '.png': 'image/png',
      '.jpg': 'image/jpeg',
      '.jpeg': 'image/jpeg',
      '.gif': 'image/gif',
      '.webp': 'image/webp',
      '.avif': 'image/avif',
      '.bmp': 'image/bmp',
      '.ico': 'image/x-icon',
      '.pdf': 'application/pdf',
      '.mp3': 'audio/mpeg',
      '.wav': 'audio/wav',
      '.ogg': 'audio/ogg',
      '.oga': 'audio/ogg',
      '.opus': 'audio/ogg',
      '.m4a': 'audio/mp4',
      '.flac': 'audio/flac',
      '.aac': 'audio/aac',
      '.weba': 'audio/webm',
      '.mp4': 'video/mp4',
      '.m4v': 'video/mp4',
      '.webm': 'video/webm',
      '.mov': 'video/quicktime',
      '.ogv': 'video/ogg',
      '.mkv': 'video/x-matroska',
      '.avi': 'video/x-msvideo',
      '.txt': 'text/plain',
      '.log': 'text/plain',
      '.md': 'text/markdown',
      '.markdown': 'text/markdown',
    };
    const isBinaryExt = [
      '.png', '.jpg', '.jpeg', '.gif', '.webp', '.avif', '.bmp', '.ico',
      '.pdf',
      '.mp3', '.wav', '.ogg', '.oga', '.opus', '.m4a', '.flac', '.aac', '.weba',
      '.mp4', '.m4v', '.webm', '.mov', '.ogv', '.mkv', '.avi',
      '.zip', '.tar', '.gz', '.dmg', '.exe', '.bin', '.tar.gz',
    ].includes(ext);

    if (isBinaryError || isBinaryExt) {
      const filename = path.basename(secretPath);
      const mimeType = mimeByExt[ext] || 'application/octet-stream';

      return {
        password: '[Void Secure File]',
        metadata: {
          'Content-Disposition': `attachment; filename="${filename}"`,
          'mimeType': mimeType,
          'filename': filename,
        },
        rawBody: '',
      };
    }
    throw err;
  }
}

/**
 * Inserts or updates a secret
 */
export async function insertSecret(
  secretPath: string,
  password: string,
  metadata: Record<string, string> = {},
  rawBody = '',
  totpUri?: string
): Promise<void> {
  let stdinData = password;

  // Append metadata keys and values
  for (const [key, value] of Object.entries(metadata)) {
    if (key.trim()) {
      stdinData += `\n${key.trim()}: ${value}`;
    }
  }

  if (totpUri && totpUri.trim()) {
    stdinData += `\n${totpUri.trim()}`;
  }

  if (rawBody.trim()) {
    stdinData += `\n${rawBody.trim()}`;
  }

  // Use insert --force to avoid confirmation prompts
  await executeGopass(['insert', '--force', secretPath], stdinData);
}

/**
 * Deletes a secret
 */
export async function deleteSecret(secretPath: string): Promise<void> {
  await executeGopass(['rm', '--force', secretPath]);
}

export interface MergeSecretPayload {
  destinationPath: string;
  sourcePath: string;
  password: string;
  metadata: Record<string, string>;
  rawBody: string;
  totpUri?: string;
  deleteSource: boolean;
}

export interface MergeSecretResult {
  destinationPath: string;
  sourcePath: string;
  deletedSource: boolean;
  deleteError?: string;
}

/**
 * Merges two secrets by saving the resolved result to destinationPath first,
 * and optionally deleting sourcePath only after destination save succeeds.
 */
export async function mergeSecrets(payload: MergeSecretPayload): Promise<MergeSecretResult> {
  const destinationPath = (payload.destinationPath || '').trim();
  const sourcePath = (payload.sourcePath || '').trim();

  if (!destinationPath || !sourcePath) {
    throw new Error('Both destination and source secret paths are required.');
  }
  if (destinationPath === sourcePath) {
    throw new Error('Destination and source secret paths must be different.');
  }

  await insertSecret(
    destinationPath,
    payload.password,
    payload.metadata,
    payload.rawBody,
    payload.totpUri
  );

  if (!payload.deleteSource) {
    return {
      destinationPath,
      sourcePath,
      deletedSource: false,
    };
  }

  try {
    await deleteSecret(sourcePath);
    return {
      destinationPath,
      sourcePath,
      deletedSource: true,
    };
  } catch (err: any) {
    return {
      destinationPath,
      sourcePath,
      deletedSource: false,
      deleteError: err?.message || String(err),
    };
  }
}

/**
 * Moves or renames a secret (or directory) using gopass mv
 */
export async function moveSecret(fromPath: string, toPath: string, force = false): Promise<void> {
  const args = force ? ['mv', '--force', fromPath, toPath] : ['mv', fromPath, toPath];
  await executeGopass(args);
}

/**
 * Sequentially moves multiple secrets, capturing per-item failures
 */
export async function moveSecrets(moves: MoveOperation[], force = false): Promise<MoveBatchResult> {
  const moved: MoveOperation[] = [];
  const failed: Array<{ from: string; to: string; error: string }> = [];

  for (const op of moves) {
    try {
      await moveSecret(op.from, op.to, force);
      moved.push(op);
    } catch (err: any) {
      failed.push({
        from: op.from,
        to: op.to,
        error: err?.message || String(err),
      });
    }
  }

  return { moved, failed };
}

/**
 * Syncs the secret store
 */
export async function syncSecrets(): Promise<void> {
  await executeGopass(['sync']);
}

/**
 * Generates a random one-time password
 */
export async function generatePassword(args: string[]): Promise<string> {
  const output = await executeGopass(['pwgen', ...args]);
  return output.trim();
}

export interface MountInfo {
  alias: string;
  path: string;
  isRoot: boolean;
}

/**
 * Execute gopass process and return raw stdout buffer
 */
export function executeGopassBinary(
  args: string[],
  stdinData?: string | Buffer,
  envOverrides?: Record<string, string>
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const processPath = getGopassPath();
    const env = {
      ...process.env,
      ...(envOverrides || {}),
      GOPASS_NO_COLOR: 'true',
      GOPASS_NON_INTERACTIVE: 'true',
    };
    const child = spawn(processPath, args, {
      env,
      stdio: stdinData !== undefined ? ['pipe', 'pipe', 'pipe'] : ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const chunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    if (child.stdin) {
      if (typeof child.stdin.on === 'function') {
        child.stdin.on('error', () => {
          // Prevent unhandled EPIPE when gopass exits before consuming stdin.
        });
      }
      if (stdinData) {
        child.stdin.write(stdinData);
      }
      child.stdin.end();
    }

    child.stdout?.on('data', (chunk: Buffer) => {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });

    child.stderr?.on('data', (data: Buffer | string) => {
      stderrChunks.push(Buffer.isBuffer(data) ? data : Buffer.from(data));
    });

    child.on('close', (code) => {
      if (code === 0) {
        resolve(Buffer.concat(chunks));
      } else {
        const stderr = Buffer.concat(stderrChunks).toString('utf8');
        reject(new Error(`gopass exited with code ${code}. Error: ${stderr.trim()}`));
      }
    });

    child.on('error', (err) => {
      reject(err);
    });
  });
}

/**
 * Retrieve mounts list
 */
export async function listMounts(): Promise<MountInfo[]> {
  const mounts: MountInfo[] = [];

  // Get root path from gopass config mounts.path
  let rootPath = '';
  try {
    const configOut = await executeGopass(['config']);
    const pathLine = configOut.split(/\r?\n/).find(l => l.startsWith('mounts.path = '));
    if (pathLine) {
      rootPath = pathLine.replace('mounts.path = ', '').trim();
    }
  } catch (err) {
    console.error('Failed to get root store path:', err);
  }

  mounts.push({
    alias: 'root',
    path: rootPath || path.join(process.env.HOME || process.env.USERPROFILE || '', '.password-store'),
    isRoot: true,
  });

  // Parse other mounts
  try {
    const mountsOut = await executeGopass(['mounts']);
    if (mountsOut.trim() !== 'No mounts') {
      const lines = mountsOut.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
      for (const line of lines) {
        // Skip root if it's printed as first line (if any)
        if (!line.includes('├──') && !line.includes('└──') && !line.includes('│')) {
          continue;
        }
        // Extract alias and path while preserving hyphens in mount names and paths
        const clean = line.replace(/^[├└│─\s]+/, '').trim();
        const match = clean.match(/^([^(]+)\s+\(([^)]+)\)$/);
        if (match) {
          mounts.push({
            alias: match[1].trim(),
            path: match[2].trim(),
            isRoot: false,
          });
        }
      }
    }
  } catch (err) {
    console.error('Failed to list mounts:', err);
  }

  return mounts;
}

/**
 * Add a new mount store
 */
export async function addMount(alias: string, storePath: string): Promise<void> {
  await executeGopass(['mounts', 'add', alias, storePath]);
}

/**
 * Remove a mount store
 */
export async function removeMount(alias: string): Promise<void> {
  await executeGopass(['mounts', 'remove', alias]);
}
