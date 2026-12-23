import { execFile } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { AppConfig, getConfigPath } from './config';

export interface PinentryStatus {
  enabled: boolean;
  launchWhenClosed: boolean;
  gpgAvailable: boolean;
  active: boolean;
  binaryExists: boolean;
  binaryPath: string;
  installedVersion: string;
  configuredPinentry: string;
  previousPinentry: string;
  homedir: string;
  error?: string;
}

export interface ReconcileResult {
  configChanged: boolean;
  reloadedAgent: boolean;
  status: PinentryStatus;
}

export interface ReconcileOptions {
  appVersion: string;
  isPackaged: boolean;
  resourcesPath: string;
  appPath: string;
  homedirOverride?: string;
  execCommand?: (file: string, args: string[]) => Promise<{ stdout: string; stderr: string }>;
}

const VOID_COMMENT = '# Managed by Void';

function defaultExec(file: string, args: string[]): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, timeout: 15000 }, (err, stdout, stderr) => {
      if (err) {
        const enriched = Object.assign(err, { stdout: stdout?.toString() || '', stderr: stderr?.toString() || '' });
        reject(enriched);
      } else {
        resolve({ stdout: stdout?.toString() || '', stderr: stderr?.toString() || '' });
      }
    });
  });
}

export function percentDecodeGpgConf(raw: string): string {
  return raw.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
    String.fromCharCode(parseInt(hex, 16))
  );
}

export function getVoidConfigDir(): string {
  return path.dirname(getConfigPath());
}

export function getPinentryMetaPath(): string {
  return path.join(getVoidConfigDir(), 'pinentry-meta.json');
}

/**
 * @deprecated Legacy TCP bearer token runtime file retired in favor of OS-native Gatekeeper IPC.
 * Retained only so startup cleanup can remove stale files left by older releases.
 */
export function getPinentryRuntimePath(): string {
  return path.join(getVoidConfigDir(), 'pinentry-runtime.json');
}

/**
 * Removes any stale legacy `pinentry-runtime.json` bearer token file left by older versions.
 */
export function cleanupLegacyPinentryRuntimeFile(runtimePath: string = getPinentryRuntimePath()): boolean {
  try {
    if (fs.existsSync(runtimePath)) {
      fs.unlinkSync(runtimePath);
      return true;
    }
  } catch {
    // Non-fatal cleanup
  }
  return false;
}

export function getBundledGatekeeperIpcPath(isPackaged: boolean, resourcesPath: string): string {
  const exeName = process.platform === 'win32' ? 'void-gatekeeper-ipc.exe' : 'void-gatekeeper-ipc';
  if (isPackaged) {
    return path.join(resourcesPath, 'bin', exeName);
  }
  const osKey = process.platform === 'win32' ? 'win' : process.platform === 'darwin' ? 'mac' : 'linux';
  return path.resolve(__dirname, '../../dist-pinentry', `${osKey}-${process.arch}`, exeName);
}

export function getStablePinentryPath(platform: NodeJS.Platform = process.platform): string {
  if (platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
    return path.join(localAppData, 'Void', 'pinentry', 'pinentry-void.exe');
  }
  if (platform === 'darwin') {
    return path.join(os.homedir(), '.local', 'share', 'void', 'pinentry', 'pinentry-void');
  }
  return path.join(os.homedir(), '.local', 'bin', 'pinentry-void');
}

export function getBundledPinentryPath(isPackaged: boolean, resourcesPath: string): string {
  const exeName = process.platform === 'win32' ? 'pinentry-void.exe' : 'pinentry-void';
  if (isPackaged) {
    return path.join(resourcesPath, 'bin', exeName);
  }
  const osKey = process.platform === 'win32' ? 'win' : process.platform === 'darwin' ? 'mac' : 'linux';
  return path.resolve(__dirname, '../../dist-pinentry', `${osKey}-${process.arch}`, exeName);
}

function isVoidPinentryValue(value: string): boolean {
  return value.toLowerCase().includes('pinentry-void');
}

function pathsMatch(a: string, b: string, platform: NodeJS.Platform = process.platform): boolean {
  const normA = a.trim();
  const normB = b.trim();
  if (platform === 'win32') {
    return normA.toLowerCase() === normB.toLowerCase();
  }
  return normA === normB;
}

export function getConfiguredPinentry(confContent: string): string {
  const cleaned = confContent.replace(/^\uFEFF/, '');
  const lines = cleaned.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    const match = trimmed.match(/^pinentry-program\s+(.+)$/i);
    if (match) {
      return match[1].trim();
    }
  }
  return '';
}

export function patchGpgAgentConf(
  existingContent: string,
  newPinentryPath: string,
  platform: NodeJS.Platform = process.platform
): { content: string; changed: boolean; previousPinentry?: string } {
  const hasBom = existingContent.startsWith('\uFEFF');
  const cleaned = existingContent.replace(/^\uFEFF/, '');
  const eol = cleaned.includes('\r\n') ? '\r\n' : '\n';
  const lines = cleaned.length > 0 ? cleaned.split(/\r?\n/) : [];

  let found = false;
  let changed = hasBom;
  let previousPinentry: string | undefined;

  const updatedLines = lines.map((line) => {
    const trimmed = line.trim();
    const match = trimmed.match(/^pinentry-program\s+(.+)$/i);
    if (!match) {
      return line;
    }
    found = true;
    const currentVal = match[1].trim();
    if (!isVoidPinentryValue(currentVal)) {
      previousPinentry = currentVal;
    }
    if (!pathsMatch(currentVal, newPinentryPath, platform)) {
      changed = true;
      return `pinentry-program ${newPinentryPath}`;
    }
    return line;
  });

  if (!found) {
    changed = true;
    while (updatedLines.length > 0 && updatedLines[updatedLines.length - 1] === '') {
      updatedLines.pop();
    }
    if (updatedLines.length > 0) {
      updatedLines.push('');
    }
    updatedLines.push(VOID_COMMENT);
    updatedLines.push(`pinentry-program ${newPinentryPath}`);
    updatedLines.push('');
  }

  const content = updatedLines.join(eol);
  return { content, changed, previousPinentry };
}

export function restoreGpgAgentConf(
  existingContent: string,
  previousPinentry?: string
): { content: string; changed: boolean } {
  const cleaned = existingContent.replace(/^\uFEFF/, '');
  const eol = cleaned.includes('\r\n') ? '\r\n' : '\n';
  const lines = cleaned.length > 0 ? cleaned.split(/\r?\n/) : [];
  const prev = (previousPinentry || '').trim();

  let changed = false;
  const out: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    const match = trimmed.match(/^pinentry-program\s+(.+)$/i);
    if (match && isVoidPinentryValue(match[1].trim())) {
      changed = true;
      if (prev && !isVoidPinentryValue(prev)) {
        out.push(`pinentry-program ${prev}`);
      } else if (out.length > 0 && out[out.length - 1].toLowerCase().includes('managed by void')) {
        out.pop();
      }
      continue;
    }
    out.push(line);
  }

  return { content: out.join(eol), changed };
}

function sha256File(filePath: string): string {
  const data = fs.readFileSync(filePath);
  return crypto.createHash('sha256').update(data).digest('hex');
}

export function writeFileNoBom(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const tmpFile = `${filePath}.tmp`;
  fs.writeFileSync(tmpFile, Buffer.from(content, 'utf-8'));
  fs.renameSync(tmpFile, filePath);
}

export function writePinentryMeta(config: AppConfig, isPackaged: boolean, appPath: string): void {
  const metaPath = getPinentryMetaPath();
  const dir = path.dirname(metaPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  let voidExePath = process.execPath;
  let voidAppArgs: string[] = [];
  if (process.platform === 'linux' && process.env.APPIMAGE) {
    voidExePath = process.env.APPIMAGE;
  } else if (!isPackaged) {
    voidExePath = process.execPath;
    voidAppArgs = [appPath];
  }

  const meta = {
    voidExePath,
    voidAppArgs,
    autoLaunch: config.pinentry?.launch_when_closed !== false,
    previousPinentry: config.pinentry?.previous_pinentry || '',
  };

  const tmpFile = `${metaPath}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(meta, null, 2), 'utf-8');
  fs.renameSync(tmpFile, metaPath);
}

export async function resolveGpgHomedir(
  execFn: (file: string, args: string[]) => Promise<{ stdout: string; stderr: string }>,
  override?: string
): Promise<{ gpgAvailable: boolean; homedir: string }> {
  if (override) {
    return { gpgAvailable: true, homedir: override };
  }
  try {
    const { stdout } = await execFn('gpgconf', ['--list-dirs', 'homedir']);
    const dir = percentDecodeGpgConf(stdout.trim());
    if (dir) {
      return { gpgAvailable: true, homedir: dir };
    }
  } catch {
    // gpgconf missing or unusable
  }
  return { gpgAvailable: false, homedir: '' };
}

export async function getPinentryStatus(
  config: AppConfig,
  execFn: (file: string, args: string[]) => Promise<{ stdout: string; stderr: string }> = defaultExec
): Promise<PinentryStatus> {
  const enabled = config.pinentry?.enabled !== false;
  const launchWhenClosed = config.pinentry?.launch_when_closed !== false;
  const binaryPath = config.pinentry?.binary_path || getStablePinentryPath();
  const binaryExists = fs.existsSync(binaryPath);
  const { gpgAvailable, homedir } = await resolveGpgHomedir(execFn);

  let configuredPinentry = '';
  if (gpgAvailable && homedir) {
    const confPath = path.join(homedir, 'gpg-agent.conf');
    if (fs.existsSync(confPath)) {
      configuredPinentry = getConfiguredPinentry(fs.readFileSync(confPath, 'utf-8'));
    }
  }

  const active =
    gpgAvailable &&
    binaryExists &&
    configuredPinentry.length > 0 &&
    pathsMatch(configuredPinentry, binaryPath);

  return {
    enabled,
    launchWhenClosed,
    gpgAvailable,
    active,
    binaryExists,
    binaryPath,
    installedVersion: config.pinentry?.installed_version || '',
    configuredPinentry,
    previousPinentry: config.pinentry?.previous_pinentry || '',
    homedir,
  };
}

async function copyBinarySafely(
  srcPath: string,
  destPath: string,
  execFn: (file: string, args: string[]) => Promise<{ stdout: string; stderr: string }>
): Promise<boolean> {
  const destDir = path.dirname(destPath);
  if (!fs.existsSync(destDir)) {
    fs.mkdirSync(destDir, { recursive: true });
  }

  if (fs.existsSync(destPath)) {
    try {
      if (sha256File(srcPath) === sha256File(destPath)) {
        return false;
      }
    } catch {
      // Proceed with overwrite
    }
  }

  try {
    fs.copyFileSync(srcPath, destPath);
  } catch (err: any) {
    // On Windows the running binary may be locked by gpg-agent; kill agent and retry once
    if (process.platform === 'win32' && (err?.code === 'EBUSY' || err?.code === 'EPERM' || err?.code === 'EACCES')) {
      try {
        await execFn('gpgconf', ['--kill', 'gpg-agent']);
      } catch {
        // Ignore
      }
      const backupPath = `${destPath}.old`;
      try {
        if (fs.existsSync(backupPath)) fs.unlinkSync(backupPath);
        if (fs.existsSync(destPath)) fs.renameSync(destPath, backupPath);
      } catch {
        // Ignore rename failure and attempt direct copy
      }
      fs.copyFileSync(srcPath, destPath);
    } else {
      throw err;
    }
  }

  if (process.platform !== 'win32') {
    fs.chmodSync(destPath, 0o755);
  }
  return true;
}

export async function reconcilePinentry(
  config: AppConfig,
  opts: ReconcileOptions
): Promise<ReconcileResult> {
  const execFn = opts.execCommand || defaultExec;
  let configChanged = false;
  let reloadedAgent = false;
  let errorMsg: string | undefined;

  if (!config.pinentry) {
    config.pinentry = {
      enabled: true,
      launch_when_closed: true,
      installed_version: '',
      binary_path: '',
    };
    configChanged = true;
  }

  try {
    writePinentryMeta(config, opts.isPackaged, opts.appPath);
  } catch (err) {
    console.error('Failed to write pinentry-meta.json:', err);
  }

  const { gpgAvailable, homedir } = await resolveGpgHomedir(execFn, opts.homedirOverride);
  if (!gpgAvailable || !homedir) {
    return {
      configChanged,
      reloadedAgent,
      status: {
        enabled: config.pinentry.enabled,
        launchWhenClosed: config.pinentry.launch_when_closed,
        gpgAvailable: false,
        active: false,
        binaryExists: fs.existsSync(getStablePinentryPath()),
        binaryPath: config.pinentry.binary_path || getStablePinentryPath(),
        installedVersion: config.pinentry.installed_version,
        configuredPinentry: '',
        previousPinentry: config.pinentry.previous_pinentry || '',
        homedir: '',
      },
    };
  }

  const confPath = path.join(homedir, 'gpg-agent.conf');
  const stablePath = getStablePinentryPath();

  if (!config.pinentry.enabled) {
    if (fs.existsSync(confPath)) {
      const originalBuf = fs.readFileSync(confPath);
      const restored = restoreGpgAgentConf(originalBuf.toString('utf-8'), config.pinentry.previous_pinentry);
      if (restored.changed) {
        writeFileNoBom(confPath, restored.content);
        try {
          await execFn('gpg-agent', ['--gpgconf-test']);
          await reloadGpgAgent(execFn);
          reloadedAgent = true;
        } catch (err: any) {
          fs.writeFileSync(confPath, originalBuf);
          errorMsg = err?.stderr || err?.message || 'Failed to validate gpg-agent.conf';
        }
      }
    }
    const status = await getPinentryStatus(config, execFn);
    if (errorMsg) status.error = errorMsg;
    return { configChanged, reloadedAgent, status };
  }

  const bundledPath = getBundledPinentryPath(opts.isPackaged, opts.resourcesPath);
  if (!fs.existsSync(bundledPath)) {
    const status = await getPinentryStatus(config, execFn);
    status.error = `Bundled pinentry binary not found at ${bundledPath}`;
    return { configChanged, reloadedAgent, status };
  }

  let binaryUpdated = false;
  try {
    binaryUpdated = await copyBinarySafely(bundledPath, stablePath, execFn);
  } catch (err: any) {
    const status = await getPinentryStatus(config, execFn);
    status.error = `Failed to install pinentry binary: ${err?.message || String(err)}`;
    return { configChanged, reloadedAgent, status };
  }

  if (config.pinentry.installed_version !== opts.appVersion || config.pinentry.binary_path !== stablePath) {
    config.pinentry.installed_version = opts.appVersion;
    config.pinentry.binary_path = stablePath;
    configChanged = true;
  }

  const hadConf = fs.existsSync(confPath);
  const originalBuf = hadConf ? fs.readFileSync(confPath) : Buffer.alloc(0);
  const patched = patchGpgAgentConf(originalBuf.toString('utf-8'), stablePath);

  if (patched.previousPinentry && !config.pinentry.previous_pinentry) {
    config.pinentry.previous_pinentry = patched.previousPinentry;
    configChanged = true;
    try {
      writePinentryMeta(config, opts.isPackaged, opts.appPath);
    } catch {
      // Non-fatal
    }
  }

  let confUpdated = false;
  if (patched.changed) {
    writeFileNoBom(confPath, patched.content);
    try {
      await execFn('gpg-agent', ['--gpgconf-test']);
      confUpdated = true;
    } catch (err: any) {
      // Roll back immediately so GPG is never left broken
      if (hadConf) {
        fs.writeFileSync(confPath, originalBuf);
      } else if (fs.existsSync(confPath)) {
        fs.unlinkSync(confPath);
      }
      errorMsg = err?.stderr || err?.message || 'gpg-agent.conf validation failed; rolled back';
    }
  }

  if ((binaryUpdated || confUpdated) && !errorMsg) {
    await reloadGpgAgent(execFn);
    reloadedAgent = true;
  }

  const status = await getPinentryStatus(config, execFn);
  if (errorMsg) status.error = errorMsg;
  return { configChanged, reloadedAgent, status };
}

export async function reloadGpgAgent(
  execFn: (file: string, args: string[]) => Promise<{ stdout: string; stderr: string }>
): Promise<void> {
  try {
    await execFn('gpgconf', ['--kill', 'gpg-agent']);
  } catch {
    // Ignore if agent was not running
  }
  try {
    await execFn('gpgconf', ['--launch', 'gpg-agent']);
  } catch {
    // Ignore; gpg will auto-launch on next use
  }
}

export async function testPinentry(): Promise<{ ok: boolean; error?: string }> {
  try {
    await defaultExec('gpg-connect-agent', [
      'GET_PASSPHRASE void_pinentry_test X Passphrase: Test%20Void%20Pinentry',
      '/bye',
    ]);
    try {
      await defaultExec('gpg-connect-agent', ['CLEAR_PASSPHRASE void_pinentry_test', '/bye']);
    } catch {
      // Ignore clear error
    }
    return { ok: true };
  } catch (err: any) {
    // Cancellation returns a non-zero exit or ERR line, which is expected for a visual test
    const combined = `${err?.stdout || ''}\n${err?.stderr || ''}\n${err?.message || ''}`;
    if (combined.includes('83886179') || combined.toLowerCase().includes('cancel')) {
      return { ok: true };
    }
    return { ok: false, error: err?.message || String(err) };
  }
}
