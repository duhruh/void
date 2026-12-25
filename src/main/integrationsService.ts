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
  mcpScriptPath: string;
  mcpLauncherPath: string;
  runLauncherPath: string;
  originHostLauncherPath: string;
  extensionDirPath: string;
  electronExecPath: string;
  isPackaged: boolean;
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
