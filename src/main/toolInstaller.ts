import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

export type InstallableToolId =
  | 'age'
  | 'age-plugin-yubikey'
  | 'age-plugin-fido2-hmac'
  | 'age-plugin-tpm'
  | 'age-plugin-se'
  | 'ykman'
  | 'jj'
  | 'gnupg';

export interface ToolCatalogEntry {
  id: InstallableToolId;
  displayName: string;
  binary: string;
  extraBinaries?: string[];
  platforms: readonly NodeJS.Platform[];
  downloadUrl: string;
  githubRepo?: string;
  wingetId?: string;
  brewFormula?: string;
}

export interface ToolInstallResult {
  ok: boolean;
  toolId: InstallableToolId;
  method?: 'github-release' | 'winget' | 'brew' | 'pipx';
  version?: string;
  installedPath?: string;
  message?: string;
  error?: string;
  fallbackUrl?: string;
}

export interface GitHubReleaseAsset {
  name: string;
  browser_download_url: string;
}

export interface GitHubReleasePayload {
  tag_name?: string;
  assets?: GitHubReleaseAsset[];
}

export type ExecCommandFn = (
  file: string,
  args: string[],
  timeoutMs?: number
) => Promise<{ stdout: string; stderr: string }>;

export interface InstallToolDeps {
  execCommand?: ExecCommandFn;
  fetch?: typeof fetch;
  platform?: NodeJS.Platform;
  arch?: string;
  binDir?: string;
}

const DEFAULT_TIMEOUT_MS = 120_000;
const PATH_REFRESH_TIMEOUT_MS = 10_000;

export const TOOL_CATALOG: Readonly<Record<InstallableToolId, ToolCatalogEntry>> = {
  age: {
    id: 'age',
    displayName: 'age',
    binary: 'age',
    extraBinaries: ['age-keygen'],
    platforms: ['darwin', 'linux', 'win32'],
    downloadUrl: 'https://github.com/FiloSottile/age/releases/latest',
    githubRepo: 'FiloSottile/age',
    wingetId: 'FiloSottile.age',
    brewFormula: 'age',
  },
  'age-plugin-yubikey': {
    id: 'age-plugin-yubikey',
    displayName: 'age-plugin-yubikey',
    binary: 'age-plugin-yubikey',
    platforms: ['darwin', 'linux', 'win32'],
    downloadUrl: 'https://github.com/str4d/age-plugin-yubikey/releases/latest',
    githubRepo: 'str4d/age-plugin-yubikey',
    brewFormula: 'age-plugin-yubikey',
  },
  'age-plugin-fido2-hmac': {
    id: 'age-plugin-fido2-hmac',
    displayName: 'age-plugin-fido2-hmac',
    binary: 'age-plugin-fido2-hmac',
    platforms: ['darwin', 'linux', 'win32'],
    downloadUrl: 'https://github.com/olastor/age-plugin-fido2-hmac/releases/latest',
    githubRepo: 'olastor/age-plugin-fido2-hmac',
    brewFormula: 'age-plugin-fido2-hmac',
  },
  'age-plugin-tpm': {
    id: 'age-plugin-tpm',
    displayName: 'age-plugin-tpm',
    binary: 'age-plugin-tpm',
    platforms: ['linux', 'win32'],
    downloadUrl: 'https://github.com/Foxboron/age-plugin-tpm/releases/latest',
    githubRepo: 'Foxboron/age-plugin-tpm',
  },
  'age-plugin-se': {
    id: 'age-plugin-se',
    displayName: 'age-plugin-se',
    binary: 'age-plugin-se',
    platforms: ['darwin'],
    downloadUrl: 'https://github.com/remko/age-plugin-se/releases/latest',
    githubRepo: 'remko/age-plugin-se',
    brewFormula: 'age-plugin-se',
  },
  ykman: {
    id: 'ykman',
    displayName: 'YubiKey Manager (ykman)',
    binary: 'ykman',
    platforms: ['darwin', 'linux', 'win32'],
    downloadUrl: 'https://www.yubico.com/support/download/yubikey-manager/',
    wingetId: 'Yubico.YubiKeyManagerCLI',
    brewFormula: 'ykman',
  },
  jj: {
    id: 'jj',
    displayName: 'Jujutsu (jj)',
    binary: 'jj',
    platforms: ['darwin', 'linux', 'win32'],
    downloadUrl: 'https://github.com/jj-vcs/jj/releases/latest',
    githubRepo: 'jj-vcs/jj',
    wingetId: 'jj-vcs.jj',
    brewFormula: 'jj',
  },
  gnupg: {
    id: 'gnupg',
    displayName: 'GnuPG',
    binary: 'gpg',
    platforms: ['darwin', 'linux', 'win32'],
    downloadUrl: 'https://gnupg.org/download/',
    wingetId: 'GnuPG.Gpg4win',
    brewFormula: 'gnupg',
  },
};

function defaultExec(
  file: string,
  args: string[],
  timeoutMs: number = DEFAULT_TIMEOUT_MS
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) {
        const enriched = Object.assign(err, {
          stdout: stdout?.toString() || '',
          stderr: stderr?.toString() || '',
        });
        reject(enriched);
      } else {
        resolve({
          stdout: stdout?.toString() || '',
          stderr: stderr?.toString() || '',
        });
      }
    });
  });
}

export function isInstallableToolId(id: unknown): id is InstallableToolId {
  return typeof id === 'string' && Object.prototype.hasOwnProperty.call(TOOL_CATALOG, id);
}

export function getToolDownloadUrl(
  toolId: InstallableToolId,
  platform: NodeJS.Platform = process.platform
): string {
  if (toolId === 'gnupg') {
    if (platform === 'win32') return 'https://www.gpg4win.org/download.html';
    if (platform === 'darwin') return 'https://gpgtools.org/';
    return 'https://gnupg.org/download/';
  }
  return TOOL_CATALOG[toolId].downloadUrl;
}

export function getToolCatalog(
  platform: NodeJS.Platform = process.platform
): ToolCatalogEntry[] {
  return (Object.values(TOOL_CATALOG) as ToolCatalogEntry[]).map((entry) => ({
    ...entry,
    downloadUrl: getToolDownloadUrl(entry.id, platform),
  }));
}

export function getVoidManagedBinDir(
  platform: NodeJS.Platform = process.platform
): string {
  if (platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(localAppData, 'Void', 'bin');
  }
  if (platform === 'darwin') {
    return path.join(os.homedir(), '.local', 'share', 'void', 'bin');
  }
  return path.join(os.homedir(), '.local', 'bin');
}

function normalizePathEntry(entry: string, platform: NodeJS.Platform): string {
  const trimmed = entry.trim().replace(/[\\/]+$/, '');
  return platform === 'win32' ? trimmed.toLowerCase() : trimmed;
}

function mergePathEntries(
  preferred: string[],
  existing: string[],
  platform: NodeJS.Platform
): string {
  const sep = platform === 'win32' ? ';' : ':';
  const seen = new Set<string>();
  const merged: string[] = [];

  for (const raw of [...preferred, ...existing]) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = normalizePathEntry(trimmed, platform);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    merged.push(trimmed);
  }

  return merged.join(sep);
}

/**
 * Prepends Void's managed binary directory (and common Homebrew paths on macOS)
 * to `process.env.PATH`, deduplicating entries.
 */
export function ensureManagedBinOnPath(
  platform: NodeJS.Platform = process.platform
): string {
  const binDir = getVoidManagedBinDir(platform);
  const sep = platform === 'win32' ? ';' : ':';
  const currentEntries = (process.env.PATH || '').split(sep);
  const preferred: string[] = [binDir];

  if (platform === 'darwin') {
    for (const candidate of ['/opt/homebrew/bin', '/usr/local/bin']) {
      if (fs.existsSync(candidate)) {
        preferred.push(candidate);
      }
    }
  }

  process.env.PATH = mergePathEntries(preferred, currentEntries, platform);
  return binDir;
}

export interface RefreshProcessPathDeps {
  execCommand?: ExecCommandFn;
  platform?: NodeJS.Platform;
  existsSync?: (filePath: string) => boolean;
}

let inFlightPathRefresh: Promise<void> | null = null;

function expandWindowsEnvVars(entry: string): string {
  return entry.replace(/%([^%]+)%/g, (match, name: string) => {
    const val = process.env[name];
    return val !== undefined ? val : match;
  });
}

function getWellKnownToolBinDirs(
  platform: NodeJS.Platform,
  existsSyncFn: (filePath: string) => boolean = fs.existsSync
): string[] {
  const home = os.homedir();
  let candidates: string[] = [];

  if (platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
    const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    candidates = [
      path.join(localAppData, 'Microsoft', 'WinGet', 'Links'),
      path.join(programFiles, 'Yubico', 'YubiKey Manager CLI'),
      path.join(programFiles, 'Yubico', 'YubiKey Manager'),
      path.join(programFilesX86, 'GnuPG', 'bin'),
      path.join(home, 'scoop', 'shims'),
      path.join(home, '.cargo', 'bin'),
    ];
  } else if (platform === 'darwin') {
    candidates = [
      '/opt/homebrew/bin',
      '/usr/local/bin',
      path.join(home, '.local', 'bin'),
      path.join(home, '.cargo', 'bin'),
      path.join(home, 'go', 'bin'),
    ];
  } else {
    candidates = [
      '/home/linuxbrew/.linuxbrew/bin',
      '/usr/local/bin',
      path.join(home, '.local', 'bin'),
      path.join(home, '.cargo', 'bin'),
      path.join(home, 'go', 'bin'),
    ];
  }

  return candidates.filter((dir) => {
    try {
      return existsSyncFn(dir);
    } catch {
      return false;
    }
  });
}

/**
 * On Windows, reloads Machine + User PATH from the registry via PowerShell and
 * merges newly installed directories into `process.env.PATH` while keeping Void's
 * managed bin directory first. Non-fatal on error.
 */
export async function refreshWindowsProcessPath(
  execFn: ExecCommandFn = defaultExec,
  platform: NodeJS.Platform = process.platform,
  deps?: { existsSync?: (filePath: string) => boolean }
): Promise<void> {
  if (platform !== 'win32') {
    return;
  }
  const managedBin = getVoidManagedBinDir(platform);
  const fallbackDirs = getWellKnownToolBinDirs(platform, deps?.existsSync);
  const currentEntries = (process.env.PATH || '').split(';');
  try {
    const { stdout } = await execFn(
      'powershell',
      [
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        "[Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')",
      ],
      PATH_REFRESH_TIMEOUT_MS
    );
    const registryEntries = stdout
      .trim()
      .split(';')
      .map((entry) => expandWindowsEnvVars(entry));
    process.env.PATH = mergePathEntries(
      [managedBin],
      [...registryEntries, ...currentEntries, ...fallbackDirs],
      platform
    );
  } catch {
    process.env.PATH = mergePathEntries(
      [managedBin],
      [...currentEntries, ...fallbackDirs],
      platform
    );
  }
}

/**
 * Refreshes `process.env.PATH` across platforms so externally installed CLI tools
 * (e.g. `ykman`, `age`, `jj`, `gpg`) are discovered without restarting Void.
 * Coalesces concurrent default calls in-flight without caching across sequential calls.
 */
export function refreshProcessPath(
  deps: RefreshProcessPathDeps = {}
): Promise<void> {
  const hasCustomDeps = Boolean(deps.execCommand || deps.platform || deps.existsSync);
  if (!hasCustomDeps && inFlightPathRefresh) {
    return inFlightPathRefresh;
  }

  const run = async (): Promise<void> => {
    const platform = deps.platform ?? process.platform;
    const execFn = deps.execCommand ?? defaultExec;
    const existsSyncFn = deps.existsSync ?? fs.existsSync;

    if (platform === 'win32') {
      await refreshWindowsProcessPath(execFn, platform, { existsSync: existsSyncFn });
      return;
    }

    const managedBin = getVoidManagedBinDir(platform);
    const sep = ':';
    const currentEntries = (process.env.PATH || '').split(sep);
    const wellKnownDirs = getWellKnownToolBinDirs(platform, existsSyncFn);

    if (platform === 'darwin') {
      const preferred: string[] = [managedBin];
      for (const candidate of ['/opt/homebrew/bin', '/usr/local/bin']) {
        if (wellKnownDirs.includes(candidate)) {
          preferred.push(candidate);
        }
      }
      process.env.PATH = mergePathEntries(
        preferred,
        [...currentEntries, ...wellKnownDirs],
        platform
      );
      return;
    }

    process.env.PATH = mergePathEntries(
      [managedBin],
      [...currentEntries, ...wellKnownDirs],
      platform
    );
  };

  if (hasCustomDeps) {
    return run();
  }

  inFlightPathRefresh = run().finally(() => {
    inFlightPathRefresh = null;
  });
  return inFlightPathRefresh;
}

function isAllowedGithubDownloadUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return (
      parsed.protocol === 'https:' &&
      (parsed.hostname === 'github.com' || parsed.hostname === 'objects.githubusercontent.com')
    );
  } catch {
    return false;
  }
}

const ARCHIVE_EXT_PATTERN = /\.(zip|tar\.gz|tgz)$/i;
const EXCLUDED_ASSET_PATTERN = /(\.proof|\.sig|\.sha256|\.asc|\.deb|\.rpm|\.apk|-source\.|source\.|-docs-|docs\.)/i;
const ANY_ARCH_TOKEN_PATTERN = /(?:^|[-_.])(amd64|x86_64|x64|arm64|aarch64|armv7|armv6|arm|386|i686|i386)(?:[-_.]|$)/i;

function matchesOs(lowerName: string, platform: NodeJS.Platform): boolean {
  if (platform === 'win32') {
    return /(windows|win64|pc-windows)/i.test(lowerName);
  }
  if (platform === 'darwin') {
    return /(darwin|macos|apple-darwin)/i.test(lowerName);
  }
  if (platform === 'linux') {
    return /linux/i.test(lowerName);
  }
  return false;
}

function matchesArch(lowerName: string, arch: string, platform: NodeJS.Platform): boolean {
  if (arch === 'x64') {
    if (/(amd64|x86_64|x64)/i.test(lowerName)) return true;
  } else if (arch === 'arm64') {
    if (/(arm64|aarch64)/i.test(lowerName)) return true;
  } else if (lowerName.includes(arch.toLowerCase())) {
    return true;
  }

  // Universal macOS fallback (e.g. age-plugin-se-v0.3.0-macos.zip)
  if (platform === 'darwin' && !ANY_ARCH_TOKEN_PATTERN.test(lowerName)) {
    return true;
  }

  return false;
}

/**
 * Selects the best matching archive asset from a GitHub Release payload for the
 * given platform and CPU architecture.
 */
export function selectGithubReleaseAsset(
  assets: GitHubReleaseAsset[],
  platform: NodeJS.Platform,
  arch: string
): GitHubReleaseAsset | null {
  if (!Array.isArray(assets) || assets.length === 0) {
    return null;
  }

  const candidates = assets.filter((asset) => {
    if (!asset?.name || !asset?.browser_download_url) return false;
    const lower = asset.name.toLowerCase();
    if (!ARCHIVE_EXT_PATTERN.test(lower)) return false;
    if (EXCLUDED_ASSET_PATTERN.test(lower)) return false;
    if (!matchesOs(lower, platform)) return false;
    if (!matchesArch(lower, arch, platform)) return false;
    return true;
  });

  if (candidates.length === 0) {
    return null;
  }

  candidates.sort((a, b) => {
    const aZip = a.name.toLowerCase().endsWith('.zip');
    const bZip = b.name.toLowerCase().endsWith('.zip');
    if (platform === 'win32') {
      if (aZip !== bZip) return aZip ? -1 : 1;
    } else {
      if (aZip !== bZip) return aZip ? 1 : -1;
    }
    // Prefer explicit arch match over universal macOS fallback.
    const aHasArch = ANY_ARCH_TOKEN_PATTERN.test(a.name.toLowerCase());
    const bHasArch = ANY_ARCH_TOKEN_PATTERN.test(b.name.toLowerCase());
    if (aHasArch !== bHasArch) return aHasArch ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  return candidates[0];
}

function findBinariesInDir(
  rootDir: string,
  targetFilenames: Set<string>
): Map<string, string> {
  const found = new Map<string, string>();
  const resolvedRoot = path.resolve(rootDir);

  const walk = (dir: string): void => {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      // Reject symlinks to avoid archive symlink escape attacks.
      if (entry.isSymbolicLink()) {
        continue;
      }
      const resolved = path.resolve(fullPath);
      const rel = path.relative(resolvedRoot, resolved);
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        continue;
      }
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const key = entry.name.toLowerCase();
        if (targetFilenames.has(key) && !found.has(key)) {
          found.set(key, fullPath);
        }
      }
    }
  };

  walk(resolvedRoot);
  return found;
}

function copyFileAtomic(srcPath: string, destPath: string, platform: NodeJS.Platform): void {
  const dir = path.dirname(destPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const tmpPath = `${destPath}.tmp-${process.pid}-${Date.now()}`;
  try {
    fs.copyFileSync(srcPath, tmpPath);
    if (platform !== 'win32') {
      fs.chmodSync(tmpPath, 0o755);
    }
    fs.renameSync(tmpPath, destPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }
}

async function isCommandAvailable(
  cmd: string,
  checkArgs: string[],
  execFn: ExecCommandFn
): Promise<boolean> {
  try {
    await execFn(cmd, checkArgs, PATH_REFRESH_TIMEOUT_MS);
    return true;
  } catch {
    return false;
  }
}

function escapePowerShellLiteral(value: string): string {
  return value.replace(/'/g, "''");
}

async function extractArchive(
  archivePath: string,
  extractDir: string,
  platform: NodeJS.Platform,
  execFn: ExecCommandFn
): Promise<void> {
  const lower = archivePath.toLowerCase();
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
    await execFn('tar', ['-xzf', archivePath, '-C', extractDir], DEFAULT_TIMEOUT_MS);
    return;
  }
  if (lower.endsWith('.zip')) {
    if (platform === 'win32') {
      const escapedSrc = escapePowerShellLiteral(archivePath);
      const escapedDest = escapePowerShellLiteral(extractDir);
      await execFn(
        'powershell',
        [
          '-NoProfile',
          '-Command',
          `Expand-Archive -LiteralPath '${escapedSrc}' -DestinationPath '${escapedDest}' -Force`,
        ],
        DEFAULT_TIMEOUT_MS
      );
      return;
    }
    try {
      await execFn('unzip', ['-q', archivePath, '-d', extractDir], DEFAULT_TIMEOUT_MS);
    } catch {
      await execFn('tar', ['-xf', archivePath, '-C', extractDir], DEFAULT_TIMEOUT_MS);
    }
    return;
  }
  throw new Error(`Unsupported archive format: ${path.basename(archivePath)}`);
}

async function installViaGithubRelease(
  entry: ToolCatalogEntry,
  platform: NodeJS.Platform,
  arch: string,
  binDir: string,
  execFn: ExecCommandFn,
  fetchFn: typeof fetch
): Promise<ToolInstallResult> {
  const fallbackUrl = getToolDownloadUrl(entry.id, platform);
  if (!entry.githubRepo) {
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: `${entry.displayName} does not have a GitHub Release source configured.`,
    };
  }

  const apiUrl = `https://api.github.com/repos/${entry.githubRepo}/releases/latest`;
  let payload: GitHubReleasePayload;
  try {
    const res = await fetchFn(apiUrl, {
      headers: {
        'User-Agent': 'Void-Desktop',
        Accept: 'application/vnd.github+json',
      },
    });
    if (!res.ok) {
      return {
        ok: false,
        toolId: entry.id,
        fallbackUrl,
        error: `Failed to fetch release metadata (HTTP ${res.status}). Use the Download Page to install manually.`,
      };
    }
    payload = (await res.json()) as GitHubReleasePayload;
  } catch (err: any) {
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: `Network error checking latest release for ${entry.displayName}: ${err?.message || String(err)}`,
    };
  }

  const asset = selectGithubReleaseAsset(payload.assets || [], platform, arch);
  if (!asset) {
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: 'No prebuilt binary is available for your platform. Use the Download Page to install manually.',
    };
  }

  if (!isAllowedGithubDownloadUrl(asset.browser_download_url)) {
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: 'Refusing to download release asset from an untrusted URL.',
    };
  }

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-tool-'));
  try {
    const downloadRes = await fetchFn(asset.browser_download_url, {
      headers: { 'User-Agent': 'Void-Desktop' },
    });
    if (!downloadRes.ok) {
      return {
        ok: false,
        toolId: entry.id,
        fallbackUrl,
        error: `Failed to download ${asset.name} (HTTP ${downloadRes.status}).`,
      };
    }

    const archivePath = path.join(tempDir, path.basename(asset.name));
    const arrayBuffer = await downloadRes.arrayBuffer();
    fs.writeFileSync(archivePath, Buffer.from(arrayBuffer));

    const extractDir = path.join(tempDir, 'extracted');
    fs.mkdirSync(extractDir, { recursive: true });
    await extractArchive(archivePath, extractDir, platform, execFn);

    const ext = platform === 'win32' ? '.exe' : '';
    const primaryFilename = `${entry.binary}${ext}`;
    const expectedFilenames = [
      primaryFilename,
      ...(entry.extraBinaries || []).map((b) => `${b}${ext}`),
    ];
    const targetSet = new Set(expectedFilenames.map((f) => f.toLowerCase()));
    const found = findBinariesInDir(extractDir, targetSet);

    const primarySrc = found.get(primaryFilename.toLowerCase());
    if (!primarySrc) {
      return {
        ok: false,
        toolId: entry.id,
        fallbackUrl,
        error: `Downloaded archive did not contain ${primaryFilename}.`,
      };
    }

    fs.mkdirSync(binDir, { recursive: true });
    const primaryDest = path.join(binDir, primaryFilename);
    copyFileAtomic(primarySrc, primaryDest, platform);

    const installedNames: string[] = [primaryFilename];
    for (const extraName of (entry.extraBinaries || []).map((b) => `${b}${ext}`)) {
      const extraSrc = found.get(extraName.toLowerCase());
      if (extraSrc) {
        copyFileAtomic(extraSrc, path.join(binDir, extraName), platform);
        installedNames.push(extraName);
      }
    }

    ensureManagedBinOnPath(platform);
    const version = payload.tag_name || undefined;
    return {
      ok: true,
      toolId: entry.id,
      method: 'github-release',
      version,
      installedPath: primaryDest,
      message: `Installed ${entry.displayName}${version ? ` ${version}` : ''} (${installedNames.join(', ')}).`,
    };
  } catch (err: any) {
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: `Failed to install ${entry.displayName}: ${err?.message || String(err)}`,
    };
  } finally {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Ignore temp cleanup errors
    }
  }
}

async function installViaWinget(
  entry: ToolCatalogEntry,
  platform: NodeJS.Platform,
  execFn: ExecCommandFn
): Promise<ToolInstallResult> {
  const fallbackUrl = getToolDownloadUrl(entry.id, platform);
  if (!entry.wingetId) {
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: `${entry.displayName} is not configured for winget installation.`,
    };
  }

  try {
    await execFn(
      'winget',
      [
        'install',
        '--exact',
        '--id',
        entry.wingetId,
        '--accept-package-agreements',
        '--accept-source-agreements',
        '--silent',
      ],
      DEFAULT_TIMEOUT_MS
    );
    await refreshWindowsProcessPath(execFn, platform);
    ensureManagedBinOnPath(platform);
    return {
      ok: true,
      toolId: entry.id,
      method: 'winget',
      message: `Installed ${entry.displayName} via winget.`,
    };
  } catch (err: any) {
    const detail = String(err?.stderr || err?.stdout || err?.message || '').trim();
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: detail
        ? `winget install failed for ${entry.displayName}: ${detail}`
        : `winget install failed for ${entry.displayName}. Use the Download Page to install manually.`,
    };
  }
}

async function installViaBrew(
  entry: ToolCatalogEntry,
  platform: NodeJS.Platform,
  execFn: ExecCommandFn
): Promise<ToolInstallResult> {
  const fallbackUrl = getToolDownloadUrl(entry.id, platform);
  if (!entry.brewFormula) {
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: `${entry.displayName} is not configured for Homebrew installation.`,
    };
  }

  const alreadyInstalled = await isCommandAvailable('brew', ['list', '--formula', entry.brewFormula], execFn);
  const subcommand = alreadyInstalled ? 'upgrade' : 'install';

  try {
    await execFn('brew', [subcommand, entry.brewFormula], DEFAULT_TIMEOUT_MS);
    await refreshProcessPath({ execCommand: execFn, platform });
    return {
      ok: true,
      toolId: entry.id,
      method: 'brew',
      message: `${alreadyInstalled ? 'Upgraded' : 'Installed'} ${entry.displayName} via Homebrew.`,
    };
  } catch (err: any) {
    const detail = String(err?.stderr || err?.message || '').trim();
    return {
      ok: false,
      toolId: entry.id,
      fallbackUrl,
      error: detail || `Homebrew ${subcommand} failed for ${entry.displayName}.`,
    };
  }
}

/**
 * Installs or upgrades a supported CLI tool using an allowlisted catalog entry.
 */
export async function installTool(
  toolId: InstallableToolId | string,
  deps: InstallToolDeps = {}
): Promise<ToolInstallResult> {
  if (!isInstallableToolId(toolId)) {
    return {
      ok: false,
      toolId: toolId as InstallableToolId,
      error: `Unknown or unsupported tool ID: ${String(toolId)}`,
    };
  }

  const platform = deps.platform ?? process.platform;
  const arch = deps.arch ?? process.arch;
  const execFn = deps.execCommand ?? defaultExec;
  const fetchFn = deps.fetch ?? globalThis.fetch;
  const binDir = deps.binDir ?? getVoidManagedBinDir(platform);
  const entry = TOOL_CATALOG[toolId];
  const fallbackUrl = getToolDownloadUrl(toolId, platform);

  if (!entry.platforms.includes(platform)) {
    return {
      ok: false,
      toolId,
      fallbackUrl,
      error: `${entry.displayName} is not supported on ${platform}.`,
    };
  }

  // GitHub-hosted CLI tools
  if (entry.githubRepo) {
    if (platform === 'darwin' && entry.brewFormula) {
      const hasBrew = await isCommandAvailable('brew', ['--version'], execFn);
      if (hasBrew) {
        const brewResult = await installViaBrew(entry, platform, execFn);
        if (brewResult.ok) {
          return brewResult;
        }
      }
    }

    const ghResult = await installViaGithubRelease(entry, platform, arch, binDir, execFn, fetchFn);
    if (ghResult.ok) {
      return ghResult;
    }

    // Fallback to winget on Windows when GitHub has no matching asset and wingetId exists.
    if (
      platform === 'win32' &&
      entry.wingetId &&
      ghResult.error?.includes('No prebuilt binary is available')
    ) {
      const wingetResult = await installViaWinget(entry, platform, execFn);
      if (wingetResult.ok) {
        return wingetResult;
      }
    }

    return ghResult;
  }

  // System / non-GitHub tools (ykman, gnupg)
  if (platform === 'win32') {
    return installViaWinget(entry, platform, execFn);
  }

  if (platform === 'darwin') {
    const hasBrew = await isCommandAvailable('brew', ['--version'], execFn);
    if (!hasBrew) {
      return {
        ok: false,
        toolId,
        fallbackUrl,
        error: `Homebrew was not found on PATH. Install ${entry.displayName} from the Download Page.`,
      };
    }
    return installViaBrew(entry, platform, execFn);
  }

  // Linux fallback for ykman
  if (toolId === 'ykman') {
    const hasPipx = await isCommandAvailable('pipx', ['--version'], execFn);
    if (hasPipx) {
      try {
        await execFn('pipx', ['install', 'yubikey-manager'], DEFAULT_TIMEOUT_MS);
        await refreshProcessPath({ execCommand: execFn, platform });
        return {
          ok: true,
          toolId,
          method: 'pipx',
          message: 'Installed YubiKey Manager (ykman) via pipx.',
        };
      } catch (err: any) {
        return {
          ok: false,
          toolId,
          fallbackUrl,
          error: `pipx install failed: ${err?.stderr || err?.message || String(err)}`,
        };
      }
    }
    const hasBrew = await isCommandAvailable('brew', ['--version'], execFn);
    if (hasBrew) {
      return installViaBrew(entry, platform, execFn);
    }
  }

  return {
    ok: false,
    toolId,
    fallbackUrl,
    error: `Automatic installation for ${entry.displayName} is unavailable on ${platform}. Use the Download Page to install manually.`,
  };
}
