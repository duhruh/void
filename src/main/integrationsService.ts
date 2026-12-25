import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ORIGIN_BRIDGE_HOST_NAME } from './firewall/originBridge';

export type McpClientId = 'antigravity' | 'claude' | 'cursor' | 'windsurf';

export interface McpClientSnippet {
  id: McpClientId;
  label: string;
  configPathHint: string;
  json: string;
}

export interface IntegrationPaths {
  cliScriptPath: string;
  cliLauncherPath: string;
  mcpScriptPath: string;
  mcpLauncherPath: string;
  runLauncherPath: string;
  originHostLauncherPath: string;
  extensionDirPath: string;
  electronExecPath: string;
  isPackaged: boolean;
}

export interface VoidCliInstallStatus {
  installed: boolean;
  binDir: string;
  shimPath: string;
  onPath: boolean;
}

export interface OriginBridgeRegistrationStatus {
  registered: boolean;
  manifestPath?: string;
  extensionId?: string;
  browsers: string[];
}

export interface IntegrationsStatusSnapshot {
  paths: IntegrationPaths;
  mcpSnippets: McpClientSnippet[];
  voidRunExample: string;
  cli: VoidCliInstallStatus;
  brokerableCount: number;
  activeLeaseCount: number;
  extensionConnected: boolean;
  currentOrigin?: string;
  originBridgeHost: OriginBridgeRegistrationStatus;
}

const CHROMIUM_EXTENSION_ID_RE = /^[a-p]{32}$/;
const FIREFOX_EXTENSION_ID = 'void-origin-bridge@duhruh.com';

export function resolveIntegrationPaths(opts: {
  isPackaged: boolean;
  resourcesPath?: string;
  appPath: string;
  execPath: string;
  platform?: NodeJS.Platform;
}): IntegrationPaths {
  const platform = opts.platform ?? process.platform;
  const isWin = platform === 'win32';
  const ext = isWin ? '.cmd' : '';

  const cliDir =
    opts.isPackaged && opts.resourcesPath
      ? path.join(opts.resourcesPath, 'cli')
      : path.join(opts.appPath, 'dist-cli');

  const extensionDirPath =
    opts.isPackaged && opts.resourcesPath
      ? path.join(opts.resourcesPath, 'extensions', 'void-origin-bridge')
      : path.join(opts.appPath, 'extensions', 'void-origin-bridge');

  return {
    cliScriptPath: path.join(cliDir, 'void.cjs'),
    cliLauncherPath: path.join(cliDir, `void${ext}`),
    mcpScriptPath: path.join(cliDir, 'void-mcp.cjs'),
    mcpLauncherPath: path.join(cliDir, `void-mcp${ext}`),
    runLauncherPath: path.join(cliDir, `void-run${ext}`),
    originHostLauncherPath: path.join(cliDir, `void-origin-host${ext}`),
    extensionDirPath,
    electronExecPath: opts.execPath,
    isPackaged: opts.isPackaged,
  };
}

export function buildMcpSnippets(
  paths: IntegrationPaths,
  platform: NodeJS.Platform = process.platform
): McpClientSnippet[] {
  const isWin = platform === 'win32';
  const serverEntry = paths.isPackaged
    ? {
        command: paths.electronExecPath,
        args: [paths.mcpScriptPath],
        env: { ELECTRON_RUN_AS_NODE: '1' },
      }
    : {
        command: 'node',
        args: [paths.mcpScriptPath],
      };

  const standardJson = JSON.stringify(
    {
      mcpServers: {
        void: serverEntry,
      },
    },
    null,
    2
  );

  return [
    {
      id: 'antigravity',
      label: 'Antigravity',
      configPathHint: isWin
        ? '%USERPROFILE%\\.gemini\\antigravity\\mcp_config.json'
        : '~/.gemini/antigravity/mcp_config.json',
      json: standardJson,
    },
    {
      id: 'claude',
      label: 'Claude Desktop',
      configPathHint: isWin
        ? '%APPDATA%\\Claude\\claude_desktop_config.json'
        : platform === 'darwin'
          ? '~/Library/Application Support/Claude/claude_desktop_config.json'
          : '~/.config/Claude/claude_desktop_config.json',
      json: standardJson,
    },
    {
      id: 'cursor',
      label: 'Cursor',
      configPathHint: isWin
        ? '%USERPROFILE%\\.cursor\\mcp.json'
        : '~/.cursor/mcp.json',
      json: standardJson,
    },
    {
      id: 'windsurf',
      label: 'Windsurf',
      configPathHint: isWin
        ? '%USERPROFILE%\\.codeium\\windsurf\\mcp_config.json'
        : '~/.codeium/windsurf/mcp_config.json',
      json: standardJson,
    },
  ];
}

export function isValidChromiumExtensionId(id: string): boolean {
  return CHROMIUM_EXTENSION_ID_RE.test(id.trim());
}

function getNativeHostManifestDirs(
  platform: NodeJS.Platform,
  homeDir: string
): { chromium: string[]; firefox: string[] } {
  if (platform === 'darwin') {
    return {
      chromium: [
        path.join(homeDir, 'Library', 'Application Support', 'Google', 'Chrome', 'NativeMessagingHosts'),
        path.join(homeDir, 'Library', 'Application Support', 'Microsoft Edge', 'NativeMessagingHosts'),
        path.join(homeDir, 'Library', 'Application Support', 'BraveSoftware', 'Brave-Browser', 'NativeMessagingHosts'),
        path.join(homeDir, 'Library', 'Application Support', 'Chromium', 'NativeMessagingHosts'),
      ],
      firefox: [
        path.join(homeDir, 'Library', 'Application Support', 'Mozilla', 'NativeMessagingHosts'),
      ],
    };
  }
  return {
    chromium: [
      path.join(homeDir, '.config', 'google-chrome', 'NativeMessagingHosts'),
      path.join(homeDir, '.config', 'microsoft-edge', 'NativeMessagingHosts'),
      path.join(homeDir, '.config', 'BraveSoftware', 'Brave-Browser', 'NativeMessagingHosts'),
      path.join(homeDir, '.config', 'chromium', 'NativeMessagingHosts'),
    ],
    firefox: [path.join(homeDir, '.mozilla', 'native-messaging-hosts')],
  };
}

function runRegAdd(keyPath: string, value: string): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile(
      'reg.exe',
      ['add', keyPath, '/ve', '/t', 'REG_SZ', '/d', value, '/f'],
      { windowsHide: true, timeout: 8000 },
      (err) => {
        if (err) reject(err);
        else resolve();
      }
    );
  });
}

export interface RegisterOriginHostDeps {
  writeFileSync?: (filePath: string, data: string) => void;
  mkdirSync?: (dirPath: string) => void;
  regAdd?: (keyPath: string, value: string) => Promise<void>;
  homeDir?: string;
}

export async function registerOriginBridgeNativeHost(
  opts: {
    extensionId?: string;
    originHostPath: string;
    userDataDir: string;
    platform?: NodeJS.Platform;
  },
  deps: RegisterOriginHostDeps = {}
): Promise<{ ok: boolean; status?: OriginBridgeRegistrationStatus; error?: string }> {
  const platform = opts.platform ?? process.platform;
  const trimmedExtId = (opts.extensionId || '').trim();
  if (trimmedExtId && !isValidChromiumExtensionId(trimmedExtId)) {
    return {
      ok: false,
      error: 'Invalid Chromium Extension ID. Copy the 32-letter ID from chrome://extensions.',
    };
  }

  const mkdirFn = deps.mkdirSync ?? ((p: string) => fs.mkdirSync(p, { recursive: true }));
  const writeFn = deps.writeFileSync ?? ((p: string, d: string) => fs.writeFileSync(p, d, 'utf-8'));
  const regAddFn = deps.regAdd ?? runRegAdd;
  const homeDir = deps.homeDir ?? os.homedir();

  const manifestDir = path.join(opts.userDataDir, 'native-messaging');
  mkdirFn(manifestDir);

  const chromiumManifestPath = path.join(manifestDir, `${ORIGIN_BRIDGE_HOST_NAME}.json`);
  const firefoxManifestPath = path.join(manifestDir, `${ORIGIN_BRIDGE_HOST_NAME}.firefox.json`);

  const chromiumManifest = {
    name: ORIGIN_BRIDGE_HOST_NAME,
    description: 'Void Origin Bridge native messaging host (origin only, local only)',
    path: opts.originHostPath,
    type: 'stdio',
    allowed_origins: trimmedExtId ? [`chrome-extension://${trimmedExtId}/`] : [],
  };
  const firefoxManifest = {
    name: ORIGIN_BRIDGE_HOST_NAME,
    description: 'Void Origin Bridge native messaging host (origin only, local only)',
    path: opts.originHostPath,
    type: 'stdio',
    allowed_extensions: [FIREFOX_EXTENSION_ID],
  };

  if (trimmedExtId) {
    writeFn(chromiumManifestPath, JSON.stringify(chromiumManifest, null, 2));
  }
  writeFn(firefoxManifestPath, JSON.stringify(firefoxManifest, null, 2));

  const registeredBrowsers: string[] = [];

  if (platform === 'win32') {
    if (trimmedExtId) {
      const targets: Array<{ name: string; key: string }> = [
        { name: 'Chrome', key: `HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts\\${ORIGIN_BRIDGE_HOST_NAME}` },
        { name: 'Edge', key: `HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\${ORIGIN_BRIDGE_HOST_NAME}` },
        { name: 'Brave', key: `HKCU\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts\\${ORIGIN_BRIDGE_HOST_NAME}` },
      ];
      for (const target of targets) {
        try {
          await regAddFn(target.key, chromiumManifestPath);
          registeredBrowsers.push(target.name);
        } catch {
          // Continue registering other browsers
        }
      }
    }
    try {
      await regAddFn(
        `HKCU\\Software\\Mozilla\\NativeMessagingHosts\\${ORIGIN_BRIDGE_HOST_NAME}`,
        firefoxManifestPath
      );
      registeredBrowsers.push('Firefox');
    } catch {
      // Ignore if registry write denied
    }
  } else {
    const dirs = getNativeHostManifestDirs(platform, homeDir);
    if (trimmedExtId) {
      for (const dir of dirs.chromium) {
        try {
          mkdirFn(dir);
          writeFn(path.join(dir, `${ORIGIN_BRIDGE_HOST_NAME}.json`), JSON.stringify(chromiumManifest, null, 2));
          registeredBrowsers.push(path.basename(path.dirname(dir)));
        } catch {
          // Best-effort per browser
        }
      }
    }
    for (const dir of dirs.firefox) {
      try {
        mkdirFn(dir);
        writeFn(path.join(dir, `${ORIGIN_BRIDGE_HOST_NAME}.json`), JSON.stringify(firefoxManifest, null, 2));
        registeredBrowsers.push('Firefox');
      } catch {
        // Best-effort
      }
    }
  }

  return {
    ok: true,
    status: {
      registered: registeredBrowsers.length > 0,
      manifestPath: trimmedExtId ? chromiumManifestPath : firefoxManifestPath,
      ...(trimmedExtId ? { extensionId: trimmedExtId } : {}),
      browsers: registeredBrowsers,
    },
  };
}

export function checkOriginBridgeHostRegistered(
  userDataDir: string,
  existsSyncFn: (p: string) => boolean = fs.existsSync,
  readFileSyncFn: (p: string) => string = (p) => fs.readFileSync(p, 'utf-8')
): OriginBridgeRegistrationStatus {
  const manifestDir = path.join(userDataDir, 'native-messaging');
  const chromiumPath = path.join(manifestDir, `${ORIGIN_BRIDGE_HOST_NAME}.json`);
  const firefoxPath = path.join(manifestDir, `${ORIGIN_BRIDGE_HOST_NAME}.firefox.json`);

  if (existsSyncFn(chromiumPath)) {
    let extensionId: string | undefined;
    try {
      const parsed = JSON.parse(readFileSyncFn(chromiumPath)) as { allowed_origins?: string[] };
      const first = parsed.allowed_origins?.[0] || '';
      const match = first.match(/^chrome-extension:\/\/([a-p]{32})\/$/);
      if (match) extensionId = match[1];
    } catch {
      // Ignore corrupt manifest
    }
    return {
      registered: true,
      manifestPath: chromiumPath,
      ...(extensionId ? { extensionId } : {}),
      browsers: ['Chrome/Edge/Brave', ...(existsSyncFn(firefoxPath) ? ['Firefox'] : [])],
    };
  }
  if (existsSyncFn(firefoxPath)) {
    return {
      registered: true,
      manifestPath: firefoxPath,
      browsers: ['Firefox'],
    };
  }
  return {
    registered: false,
    browsers: [],
  };
}

export function getVoidCliBinDir(
  platform: NodeJS.Platform = process.platform,
  homeDir: string = os.homedir(),
  localAppData?: string
): string {
  const pathMod = platform === 'win32' ? path.win32 : path.posix;
  if (platform === 'win32') {
    const base = localAppData || process.env.LOCALAPPDATA || pathMod.join(homeDir, 'AppData', 'Local');
    return pathMod.join(base, 'Void', 'bin');
  }
  return pathMod.join(homeDir, '.local', 'bin');
}

export function checkVoidCliInPath(
  opts: {
    platform?: NodeJS.Platform;
    homeDir?: string;
    localAppData?: string;
    envPath?: string;
  } = {},
  existsSyncFn: (p: string) => boolean = fs.existsSync
): VoidCliInstallStatus {
  const platform = opts.platform ?? process.platform;
  const pathMod = platform === 'win32' ? path.win32 : path.posix;
  const binDir = getVoidCliBinDir(platform, opts.homeDir, opts.localAppData);
  const shimPath = pathMod.join(binDir, platform === 'win32' ? 'void.cmd' : 'void');
  const sep = platform === 'win32' ? ';' : ':';
  const normalize = (p: string) => {
    const resolved = pathMod.resolve(p).replace(/[\\/]+$/, '');
    return platform === 'win32' ? resolved.toLowerCase() : resolved;
  };
  const targetNorm = normalize(binDir);
  const pathEntries = (opts.envPath ?? process.env.PATH ?? '').split(sep).filter(Boolean);
  const onPath = pathEntries.some((entry) => {
    try {
      return normalize(entry) === targetNorm;
    } catch {
      return false;
    }
  });
  return {
    installed: existsSyncFn(shimPath) && onPath,
    binDir,
    shimPath,
    onPath,
  };
}

export interface InstallVoidCliDeps {
  mkdirSync?: (p: string) => void;
  writeFileSync?: (p: string, data: string) => void;
  chmodSync?: (p: string, mode: number) => void;
  symlinkSync?: (target: string, linkPath: string) => void;
  unlinkSync?: (p: string) => void;
  existsSync?: (p: string) => boolean;
  updateWindowsUserPath?: (binDir: string) => Promise<{ added: boolean; error?: string }>;
}

function defaultUpdateWindowsUserPath(binDir: string): Promise<{ added: boolean; error?: string }> {
  const psScript = [
    `$dir = '${binDir.replace(/'/g, "''")}'`,
    "$cur = [Environment]::GetEnvironmentVariable('Path', 'User')",
    "if (-not $cur) { $cur = '' }",
    "$parts = $cur.Split(';') | Where-Object { $_ -ne '' }",
    "$exists = $parts | Where-Object { $_.TrimEnd('\\').ToLowerInvariant() -eq $dir.TrimEnd('\\').ToLowerInvariant() }",
    "if (-not $exists) {",
    "  $next = ($parts + $dir) -join ';'",
    "  [Environment]::SetEnvironmentVariable('Path', $next, 'User')",
    "  Write-Output 'ADDED'",
    "} else {",
    "  Write-Output 'EXISTS'",
    "}",
  ].join('; ');

  return new Promise((resolve) => {
    execFile(
      'powershell',
      ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', psScript],
      { windowsHide: true, timeout: 10000 },
      (err, stdout) => {
        if (err) {
          resolve({ added: false, error: err.message });
          return;
        }
        resolve({ added: String(stdout).includes('ADDED') });
      }
    );
  });
}

export async function installVoidCliToPath(
  opts: {
    paths: IntegrationPaths;
    platform?: NodeJS.Platform;
    homeDir?: string;
    localAppData?: string;
    envPath?: string;
  },
  deps: InstallVoidCliDeps = {}
): Promise<{ ok: boolean; status: VoidCliInstallStatus; message: string; error?: string }> {
  const platform = opts.platform ?? process.platform;
  const pathMod = platform === 'win32' ? path.win32 : path.posix;
  const binDir = getVoidCliBinDir(platform, opts.homeDir, opts.localAppData);
  const shimPath = pathMod.join(binDir, platform === 'win32' ? 'void.cmd' : 'void');

  const mkdirFn = deps.mkdirSync ?? ((p: string) => fs.mkdirSync(p, { recursive: true }));
  const writeFn = deps.writeFileSync ?? ((p: string, d: string) => fs.writeFileSync(p, d, 'utf-8'));
  const chmodFn = deps.chmodSync ?? ((p: string, mode: number) => fs.chmodSync(p, mode));
  const symlinkFn = deps.symlinkSync ?? ((t: string, l: string) => fs.symlinkSync(t, l));
  const unlinkFn = deps.unlinkSync ?? ((p: string) => fs.unlinkSync(p));
  const existsFn = deps.existsSync ?? fs.existsSync;
  const updateWinPath = deps.updateWindowsUserPath ?? defaultUpdateWindowsUserPath;

  try {
    mkdirFn(binDir);
    if (platform === 'win32') {
      const cmdContent = opts.paths.isPackaged
        ? [
            '@echo off',
            'setlocal',
            'for /f "tokens=2 delims=:" %%a in (\'chcp 2^>nul\') do set "_VOID_CP=%%a"',
            'if defined _VOID_CP set "_VOID_CP=%_VOID_CP: =%"',
            'chcp 65001 >nul 2>&1',
            'set "ELECTRON_RUN_AS_NODE=1"',
            `"${opts.paths.electronExecPath}" "${opts.paths.cliScriptPath}" %*`,
            'set "_VOID_RC=%ERRORLEVEL%"',
            'if defined _VOID_CP chcp %_VOID_CP% >nul 2>&1',
            'exit /b %_VOID_RC%',
            '',
          ].join('\r\n')
        : [
            '@echo off',
            'setlocal',
            'for /f "tokens=2 delims=:" %%a in (\'chcp 2^>nul\') do set "_VOID_CP=%%a"',
            'if defined _VOID_CP set "_VOID_CP=%_VOID_CP: =%"',
            'chcp 65001 >nul 2>&1',
            `node "${opts.paths.cliScriptPath}" %*`,
            'set "_VOID_RC=%ERRORLEVEL%"',
            'if defined _VOID_CP chcp %_VOID_CP% >nul 2>&1',
            'exit /b %_VOID_RC%',
            '',
          ].join('\r\n');
      writeFn(shimPath, cmdContent);
      const pathRes = await updateWinPath(binDir);
      if (pathRes.error) {
        return {
          ok: false,
          status: { installed: false, binDir, shimPath, onPath: false },
          message: `Wrote ${shimPath}, but failed to update User PATH.`,
          error: pathRes.error,
        };
      }
      return {
        ok: true,
        status: { installed: true, binDir, shimPath, onPath: true },
        message: pathRes.added
          ? `Installed "void" CLI to ${shimPath} and added ${binDir} to your User PATH. Open a new terminal to run "void status" or "void run -- docker compose up".`
          : `Updated "void" CLI at ${shimPath} (already on your User PATH).`,
      };
    }

    if (existsFn(shimPath)) {
      try {
        unlinkFn(shimPath);
      } catch {
        // Ignore if broken symlink race
      }
    }
    symlinkFn(opts.paths.cliLauncherPath, shimPath);
    try {
      chmodFn(opts.paths.cliLauncherPath, 0o755);
    } catch {
      // Ignore if read-only app bundle
    }
    const check = checkVoidCliInPath(
      { platform, homeDir: opts.homeDir, localAppData: opts.localAppData, envPath: opts.envPath },
      () => true
    );
    return {
      ok: true,
      status: { installed: true, binDir, shimPath, onPath: check.onPath },
      message: check.onPath
        ? `Installed "void" CLI symlink at ${shimPath}. Try "void status" in your terminal!`
        : `Installed "void" CLI at ${shimPath}. Add "${binDir}" to your shell PATH (e.g. export PATH="$HOME/.local/bin:$PATH").`,
    };
  } catch (err: any) {
    return {
      ok: false,
      status: { installed: false, binDir, shimPath, onPath: false },
      message: 'Failed to install "void" CLI.',
      error: err?.message || String(err),
    };
  }
}
