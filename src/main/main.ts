import { app, BrowserWindow, globalShortcut, ipcMain, Menu, Tray, nativeImage, net, nativeTheme, clipboard, dialog, screen, powerMonitor } from 'electron';
import * as path from 'path';
import * as fs from 'fs';
import { loadConfig, saveConfig, AppConfig } from './config';
import { PinentryServer, PinentryRequest, PinentryResponse } from './pinentryServer';
import {
  reconcilePinentry,
  getPinentryStatus,
  testPinentry,
  getPinentryRuntimePath,
} from './pinentryInstaller';
import {
  listSecrets,
  showSecret,
  insertSecret,
  deleteSecret,
  syncSecrets,
  setGopassPath,
  generatePassword,
  executeGopassBinary,
  listMounts,
  addMount,
  removeMount
} from './gopass';

// Extend PATH on macOS to ensure standard Homebrew/Macports binaries (like gopass and gpg) are discoverable when run from GUI launch contexts
if (process.platform === 'darwin') {
  const commonPaths = ['/opt/homebrew/bin', '/usr/local/bin'];
  const currentPath = process.env.PATH || '';
  const pathParts = currentPath.split(':');
  const newPaths = commonPaths.filter(p => !pathParts.includes(p));
  if (newPaths.length > 0) {
    process.env.PATH = [...newPaths, ...pathParts].join(':');
  }
}

let quickAccessWindow: BrowserWindow | null = null;
let dashboardWindow: BrowserWindow | null = null;
let pwgenWindow: BrowserWindow | null = null;
let pinentryWindow: BrowserWindow | null = null;
let pinentryServer: PinentryServer | null = null;
let pendingPinentryResolve: ((res: PinentryResponse) => void) | null = null;
let activePinentryRequest: PinentryRequest | null = null;
let tray: Tray | null = null;
let currentConfig: AppConfig;

const isPinentryOnly = process.argv.includes('--pinentry-only');
const pinentryRuntimeArg =
  process.argv.find(a => a.startsWith('--pinentry-runtime='))?.slice('--pinentry-runtime='.length) || '';
let pinentryIdleTimer: NodeJS.Timeout | null = null;

function getAppIconPath(mode: string, type: 'tray' | 'window'): string {
  const isDark = mode === 'dark' || (mode === 'system' && nativeTheme.shouldUseDarkColors);
  const sizeSuffix = type === 'tray' ? '_16.png' : '_256.png';
  const iconName = `${isDark ? 'dark' : 'light'}${sizeSuffix}`;
  
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'assets', iconName);
  } else {
    return path.resolve(__dirname, '../../src/assets', iconName);
  }
}

function updateAppIcons() {
  const trayIconPath = getAppIconPath(currentConfig.theme.mode, 'tray');
  const winIconPath = getAppIconPath(currentConfig.theme.mode, 'window');

  if (tray) {
    tray.setImage(nativeImage.createFromPath(trayIconPath));
  }
  if (dashboardWindow) {
    dashboardWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (quickAccessWindow) {
    quickAccessWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (pwgenWindow) {
    pwgenWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (pinentryWindow) {
    pinentryWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
}

function updateContentProtection() {
  const isE2E = process.env.E2E_TEST === 'true';
  const protect = isE2E ? false : !(currentConfig?.developer?.enabled && currentConfig?.developer?.enable_screenshots);
  if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
    quickAccessWindow.setContentProtection(protect);
  }
  if (dashboardWindow && !dashboardWindow.isDestroyed()) {
    dashboardWindow.setContentProtection(protect);
  }
  if (pwgenWindow && !pwgenWindow.isDestroyed()) {
    pwgenWindow.setContentProtection(protect);
  }
  if (pinentryWindow && !pinentryWindow.isDestroyed()) {
    pinentryWindow.setContentProtection(protect);
  }
}

function checkDevServer(): Promise<boolean> {
  return new Promise((resolve) => {
    const request = net.request({
      method: 'GET',
      protocol: 'http:',
      hostname: 'localhost',
      port: 5173,
      path: '/'
    });
    
    let resolved = false;
    const timer = setTimeout(() => {
      if (!resolved) {
        resolved = true;
        request.abort();
        resolve(false);
      }
    }, 200);

    request.on('response', () => {
      if (!resolved) {
        resolved = true;
        clearTimeout(timer);
        resolve(true);
      }
    });
    
    request.on('error', () => {
      if (!resolved) {
        resolved = true;
        clearTimeout(timer);
        resolve(false);
      }
    });
    
    request.end();
  });
}

// A simple base64-encoded 16x16 PNG key icon for the tray
const TRAY_ICON_BASE64 = 
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAP0lEQVR42mNkoBAwUqifAWwgZGBg+M9AIWAcNYCBYdQABoZRABgGIIXRgEUBowEwDAwGwCgwGACjwGAAjAJCBgYAH98ED3gLqioAAAAASUVORK5CYII=';

function createTray() {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'tray');
  const icon = nativeImage.createFromPath(iconPath);
  tray = new Tray(icon);
  
  const contextMenu = Menu.buildFromTemplate([
    { label: 'Quick Access', click: () => toggleQuickAccess() },
    { label: 'Dashboard', click: () => showDashboard() },
    { type: 'separator' },
    { label: 'Quit', click: () => quitApp() }
  ]);

  tray.setToolTip('Void');
  tray.setContextMenu(contextMenu);
  tray.on('double-click', () => {
    showDashboard();
  });
}

function createQuickAccessWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  quickAccessWindow = new BrowserWindow({
    width: 600,
    height: 450,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: true,
    transparent: true,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  // Enable Screen Capture Block (Window Occlusion)
  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/quick-access';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/quick-access`;

  if (useDevServer && !app.isPackaged) {
    quickAccessWindow.loadURL(devServerUrl);
  } else {
    quickAccessWindow.loadURL(localFilePath);
  }

  quickAccessWindow.on('blur', () => {
    if (currentConfig.application.hide_on_blur) {
      quickAccessWindow?.hide();
    }
  });
}

function createDashboardWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  dashboardWindow = new BrowserWindow({
    width: 1422,
    height: 800,
    minWidth: 800,
    minHeight: 600,
    show: false,
    frame: false,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      backgroundThrottling: false
    }
  });

  // Enable Screen Capture Block (Window Occlusion)
  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/dashboard';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/dashboard`;

  if (useDevServer && !app.isPackaged) {
    dashboardWindow.loadURL(devServerUrl);
  } else {
    dashboardWindow.loadURL(localFilePath);
  }

  // Prevent app from quitting on dashboard close, just hide it (except in E2E tests)
  dashboardWindow.on('close', (e) => {
    if (!(app as any).isQuitting && process.env.E2E_TEST !== 'true') {
      e.preventDefault();
      dashboardWindow?.hide();
    }
    return false;
  });
}

function createPwgenWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  pwgenWindow = new BrowserWindow({
    width: 400,
    height: 220,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: true,
    transparent: true,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/pwgen';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/pwgen`;

  if (useDevServer && !app.isPackaged) {
    pwgenWindow.loadURL(devServerUrl);
  } else {
    pwgenWindow.loadURL(localFilePath);
  }

  pwgenWindow.on('blur', () => {
    pwgenWindow?.hide();
  });
}

function createPinentryWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  pinentryWindow = new BrowserWindow({
    width: 460,
    height: 360,
    frame: false,
    resizable: false,
    minimizable: false,
    maximizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: false,
    transparent: true,
    title: 'Void Pinentry',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false
    }
  });

  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/pinentry';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/pinentry`;

  if (useDevServer && !app.isPackaged) {
    pinentryWindow.loadURL(devServerUrl);
  } else {
    pinentryWindow.loadURL(localFilePath);
  }

  pinentryWindow.on('close', (e) => {
    if (pendingPinentryResolve) {
      const resolve = pendingPinentryResolve;
      pendingPinentryResolve = null;
      activePinentryRequest = null;
      resolve({ ok: false, errorCode: 83886179, errorMessage: 'Operation cancelled' });
    }
    if (!(app as any).isQuitting && !isPinentryOnly && process.env.E2E_TEST !== 'true') {
      e.preventDefault();
      pinentryWindow?.hide();
    }
    return false;
  });
}

function centerWindowOnCursorDisplay(win: BrowserWindow) {
  try {
    const cursor = screen.getCursorScreenPoint();
    const display = screen.getDisplayNearestPoint(cursor);
    const { x, y, width, height } = display.workArea;
    const bounds = win.getBounds();
    const posX = Math.round(x + (width - bounds.width) / 2);
    const posY = Math.round(y + (height - bounds.height) / 2);
    win.setPosition(posX, posY);
  } catch {
    win.center();
  }
}

async function showPinentryPrompt(req: PinentryRequest): Promise<PinentryResponse> {
  if (pinentryIdleTimer) {
    clearTimeout(pinentryIdleTimer);
    pinentryIdleTimer = null;
  }

  if (!pinentryWindow || pinentryWindow.isDestroyed()) {
    const useDevServer = await checkDevServer();
    createPinentryWindow(useDevServer);
  }

  const win = pinentryWindow!;
  activePinentryRequest = req;

  return new Promise<PinentryResponse>((resolve) => {
    pendingPinentryResolve = resolve;

    const deliver = () => {
      if (win.isDestroyed()) return;
      centerWindowOnCursorDisplay(win);
      win.webContents.send('pinentry:prompt', req);
      win.show();
      win.focus();
      try {
        win.setAlwaysOnTop(true, 'screen-saver');
      } catch {
        win.setAlwaysOnTop(true);
      }
    };

    if (win.webContents.isLoading && win.webContents.isLoading()) {
      win.webContents.once('did-finish-load', deliver);
    } else {
      deliver();
    }
  });
}

function resetPinentryIdleTimer() {
  if (!isPinentryOnly) return;
  if (pinentryIdleTimer) {
    clearTimeout(pinentryIdleTimer);
  }
  pinentryIdleTimer = setTimeout(() => {
    if (!pendingPinentryResolve) {
      quitApp();
    }
  }, 5 * 60 * 1000);
}

function togglePwgen() {
  if (!pwgenWindow) return;

  if (pwgenWindow.isVisible()) {
    pwgenWindow.hide();
  } else {
    pwgenWindow.center();
    pwgenWindow.show();
    pwgenWindow.focus();
    pwgenWindow.webContents.send('pwgen:show');
  }
}

function toggleQuickAccess() {
  if (!quickAccessWindow) return;

  if (quickAccessWindow.isVisible()) {
    quickAccessWindow.hide();
  } else {
    quickAccessWindow.center();
    quickAccessWindow.show();
    quickAccessWindow.focus();
    quickAccessWindow.webContents.send('quick-access:show');
  }
}

function showDashboard() {
  if (!dashboardWindow) return;
  if (dashboardWindow.isMinimized()) {
    dashboardWindow.restore();
  }
  dashboardWindow.show();
  dashboardWindow.focus();
  // Force window to foreground (bypasses OS focus-stealing prevention during silent installer relaunches)
  dashboardWindow.setAlwaysOnTop(true);
  dashboardWindow.setAlwaysOnTop(false);
}

function registerGlobalShortcut() {
  globalShortcut.unregisterAll();
  const shortcut = currentConfig.application.global_hotkey;
  try {
    globalShortcut.register(shortcut, () => {
      toggleQuickAccess();
    });
  } catch (err) {
    console.error(`Failed to register global shortcut: ${shortcut}`, err);
  }

  const pwgenShortcut = currentConfig.application.global_pwgen_hotkey;
  try {
    if (pwgenShortcut) {
      globalShortcut.register(pwgenShortcut, () => {
        togglePwgen();
      });
    }
  } catch (err) {
    console.error(`Failed to register global pwgen shortcut: ${pwgenShortcut}`, err);
  }
}

function quitApp() {
  (app as any).isQuitting = true;
  globalShortcut.unregisterAll();
  app.quit();
}

function applyLoginSettings(config: AppConfig) {
  try {
    if (app.isPackaged) {
      app.setLoginItemSettings({
        openAtLogin: config.application.start_at_login,
        path: app.getPath('exe'),
      });
    }
  } catch (err) {
    console.error('Failed to set login item settings:', err);
  }
}

// Binds IPC signals
let clipboardPurgeTimer: NodeJS.Timeout | null = null;

function setupIpcHandlers() {
  ipcMain.handle('gopass:list', async () => {
    return listSecrets();
  });

  ipcMain.handle('gopass:show', async (_, secretPath: string) => {
    return showSecret(secretPath);
  });

  ipcMain.handle('gopass:insert', async (_, secretPath: string, password: string, metadata: Record<string, string>, rawBody: string) => {
    await insertSecret(secretPath, password, metadata, rawBody);
    // If auto_sync is enabled, trigger background sync
    if (currentConfig.gopass_core.auto_sync_on_write) {
      syncSecrets().catch(err => console.error('Sync failed:', err));
    }
  });

  ipcMain.handle('gopass:delete', async (_, secretPath: string) => {
    await deleteSecret(secretPath);
    if (currentConfig.gopass_core.auto_sync_on_write) {
      syncSecrets().catch(err => console.error('Sync failed:', err));
    }
  });

  ipcMain.handle('gopass:sync', async () => {
    return syncSecrets();
  });

  ipcMain.handle('config:load', async () => {
    return currentConfig;
  });

  ipcMain.handle('config:save', async (_, config: AppConfig) => {
    const prevPinentryEnabled = currentConfig?.pinentry?.enabled;
    const prevPinentryLaunch = currentConfig?.pinentry?.launch_when_closed;
    currentConfig = config;
    if (config.gopass_core.executable_path) {
      setGopassPath(config.gopass_core.executable_path);
    }
    saveConfig(config);
    registerGlobalShortcut();
    updateAppIcons();
    updateContentProtection();
    applyLoginSettings(config);

    const pinentrySettingsChanged =
      prevPinentryEnabled !== config.pinentry?.enabled ||
      prevPinentryLaunch !== config.pinentry?.launch_when_closed;
    if (pinentrySettingsChanged && !process.env.VITEST && process.env.E2E_TEST !== 'true') {
      try {
        const result = await reconcilePinentry(currentConfig, {
          appVersion: app.getVersion(),
          isPackaged: app.isPackaged,
          resourcesPath: process.resourcesPath,
          appPath: app.getAppPath(),
        });
        if (result.configChanged) {
          saveConfig(currentConfig);
        }
      } catch (err) {
        console.error('Failed to reconcile pinentry settings:', err);
      }
    }

    // Broadcast config change to all windows
    quickAccessWindow?.webContents.send('config:changed', currentConfig);
    pwgenWindow?.webContents.send('config:changed', currentConfig);
    dashboardWindow?.webContents.send('config:changed', currentConfig);
    pinentryWindow?.webContents.send('config:changed', currentConfig);
  });

  ipcMain.handle('pinentry:get-active', async () => {
    return activePinentryRequest;
  });

  ipcMain.handle('pinentry:respond', async (_, response: PinentryResponse) => {
    const resolve = pendingPinentryResolve;
    pendingPinentryResolve = null;
    activePinentryRequest = null;
    if (pinentryWindow && !pinentryWindow.isDestroyed()) {
      pinentryWindow.hide();
    }
    if (resolve) {
      resolve(response);
    }
    resetPinentryIdleTimer();
  });

  ipcMain.handle('pinentry:status', async () => {
    return getPinentryStatus(currentConfig);
  });

  ipcMain.handle('pinentry:test', async () => {
    return testPinentry();
  });

  ipcMain.handle('win:hide-quick-access', async () => {
    quickAccessWindow?.hide();
  });

  ipcMain.handle('win:open-dashboard', async () => {
    showDashboard();
  });

  ipcMain.handle('win:minimize', async () => {
    dashboardWindow?.minimize();
  });

  ipcMain.handle('win:maximize', async () => {
    if (dashboardWindow) {
      if (dashboardWindow.isMaximized()) {
        dashboardWindow.unmaximize();
      } else {
        dashboardWindow.maximize();
      }
    }
  });

  ipcMain.handle('win:close', async (_, reallyQuit?: boolean) => {
    if (reallyQuit) {
      (app as any).isQuitting = true;
    }
    dashboardWindow?.close();
  });

  ipcMain.handle('gopass:pwgen', async (_, argsStr: string) => {
    const args = argsStr.split(/\s+/).filter(Boolean);
    return generatePassword(args);
  });

  ipcMain.handle('win:hide-pwgen', async () => {
    pwgenWindow?.hide();
  });

  ipcMain.handle('gopass:mounts:list', async () => {
    return listMounts();
  });

  ipcMain.handle('gopass:mounts:add', async (_, alias: string, storePath: string) => {
    await addMount(alias, storePath);
  });

  ipcMain.handle('gopass:mounts:remove', async (_, alias: string) => {
    await removeMount(alias);
  });

  ipcMain.handle('gopass:binary:read', async (_, secretPath: string) => {
    const tempDir = app.getPath('temp');
    const tempFilePath = path.join(tempDir, `void_temp_${Date.now()}_${path.basename(secretPath)}`);
    try {
      await executeGopassBinary(['fscopy', secretPath, tempFilePath]);
      if (fs.existsSync(tempFilePath)) {
        const buffer = fs.readFileSync(tempFilePath);
        const base64Data = buffer.toString('base64');
        fs.unlinkSync(tempFilePath);
        return base64Data;
      }
      throw new Error('Temp file was not written');
    } catch (err) {
      if (fs.existsSync(tempFilePath)) {
        fs.unlinkSync(tempFilePath);
      }
      console.error('Binary read failed:', err);
      throw err;
    }
  });

  ipcMain.handle('gopass:binary:import', async (_, secretPath: string, localPath: string) => {
    await executeGopassBinary(['fscopy', localPath, secretPath]);
  });

  ipcMain.handle('gopass:binary:export', async (event, secretPath: string, filename: string) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return;
    const result = await dialog.showSaveDialog(window, {
      defaultPath: filename,
      title: 'Save Attachment',
    });
    if (result.canceled || !result.filePath) return;
    await executeGopassBinary(['fscopy', secretPath, result.filePath]);
  });

  ipcMain.handle('win:select-directory', async (event) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return null;
    const result = await dialog.showOpenDialog(window, {
      properties: ['openDirectory'],
    });
    if (result.canceled) return null;
    return result.filePaths[0];
  });

  ipcMain.handle('clipboard:write', async (_, text: string, isPassword?: boolean) => {
    clipboard.writeText(text);
    if (clipboardPurgeTimer) {
      clearTimeout(clipboardPurgeTimer);
      clipboardPurgeTimer = null;
    }
    if (isPassword) {
      const delay = (currentConfig.application.clipboard_purge_delay_seconds || 30) * 1000;
      clipboardPurgeTimer = setTimeout(() => {
        if (clipboard.readText() === text) {
          clipboard.clear();
        }
      }, delay);
    }
  });

  ipcMain.handle('gopass:version', async () => {
    return app.getVersion();
  });

  ipcMain.handle('gopass:update:check', async () => {
    if (process.env.VOID_DEBUG_UPDATE === 'true' || (currentConfig.developer?.enabled && currentConfig.developer?.simulate_updates)) {
      return {
        updateAvailable: true,
        version: '9.9.9-debug',
        url: 'mock://updater-simulation-url'
      };
    }
    try {
      const response = await net.fetch('https://duhruh.me/void/update.json');
      if (!response.ok) {
        throw new Error(`HTTP error ${response.status}`);
      }
      const data = await response.json();
      
      const currentVersion = app.getVersion();
      const remoteVersion = data.version;
      
      const cleanV1 = currentVersion.replace(/^v/, '');
      const cleanV2 = remoteVersion.replace(/^v/, '');
      const parts1 = cleanV1.split('.').map(Number);
      const parts2 = cleanV2.split('.').map(Number);
      
      let isNewer = false;
      for (let i = 0; i < Math.max(parts1.length, parts2.length); i++) {
        const p1 = parts1[i] || 0;
        const p2 = parts2[i] || 0;
        if (p2 > p1) {
          isNewer = true;
          break;
        }
        if (p1 > p2) {
          break;
        }
      }
      
      if (isNewer) {
        const platformKey = `${process.platform}-${process.arch}`;
        const url = data.platforms[platformKey] || data.platforms[`${process.platform}-x64`] || '';
        return {
          updateAvailable: !!url,
          version: remoteVersion,
          url
        };
      }
      
      return { updateAvailable: false };
    } catch (err: any) {
      console.error('Update check failed:', err);
      return { updateAvailable: false, error: err.message || String(err) };
    }
  });

  ipcMain.handle('gopass:update:install', async (_, url: string) => {
    if (process.env.VOID_DEBUG_UPDATE === 'true' || (currentConfig.developer?.enabled && currentConfig.developer?.simulate_updates)) {
      return new Promise<void>((resolve) => {
        let progress = 0;
        const timer = setInterval(() => {
          progress += 5;
          if (dashboardWindow && !dashboardWindow.isDestroyed()) {
            dashboardWindow.webContents.send('gopass:update:progress', { progress });
          }
          if (progress >= 100) {
            clearInterval(timer);
            setTimeout(() => {
              console.log('Update simulation finished successfully. Relaunching...');
              resolve();
              app.relaunch();
              app.exit(0);
            }, 1500);
          }
        }, 150);
      });
    }
    return new Promise<void>((resolve, reject) => {
      const tempDir = app.getPath('temp');
      const downloadDir = process.platform === 'win32' ? path.dirname(process.execPath) : tempDir;
      const ext = path.extname(url) || (process.platform === 'win32' ? '.exe' : '');
      const installerPath = path.join(downloadDir, `void_installer_${Date.now()}${ext}`);
      
      console.log(`Starting update download from: ${url} to: ${installerPath}`);
      
      const request = net.request(url);
      request.on('response', (response) => {
        if (response.statusCode !== 200) {
          reject(new Error(`Failed to download installer: HTTP ${response.statusCode}`));
          return;
        }
        
        const totalBytes = parseInt(response.headers['content-length'] as string || '0', 10);
        let downloadedBytes = 0;
        const fileStream = fs.createWriteStream(installerPath);
        
        response.on('data', (chunk) => {
          downloadedBytes += chunk.length;
          fileStream.write(chunk);
          
          if (totalBytes > 0) {
            const percent = Math.round((downloadedBytes / totalBytes) * 100);
            if (dashboardWindow && !dashboardWindow.isDestroyed()) {
              dashboardWindow.webContents.send('gopass:update:progress', { progress: percent });
            }
          }
        });
        
        response.on('end', () => {
          fileStream.end();
        });
        
        fileStream.on('finish', () => {
          console.log(`Download finished. Executing installer: ${installerPath}`);
          try {
            if (process.platform === 'win32') {
              const updaterVbsPath = path.join(tempDir, 'void_updater.vbs');
              const appPath = process.execPath;
              const parentPid = process.pid;
              const vbsContent = `Set WshShell = CreateObject("WScript.Shell")
Set wmi = GetObject("winmgmts:")
Do
  Set procs = wmi.ExecQuery("Select * from Win32_Process Where ProcessId = ${parentPid}")
  If procs.Count = 0 Then Exit Do
  WScript.Sleep 200
Loop
WScript.Sleep 500
WshShell.Run """${installerPath.replace(/"/g, '""')}"" /S", 0, True
WshShell.Run """${appPath.replace(/"/g, '""')}"" --post-update"
Set fso = CreateObject("Scripting.FileSystemObject")
fso.DeleteFile WScript.ScriptFullName
`;
              fs.writeFileSync(updaterVbsPath, vbsContent, 'utf-8');
              
              const { spawn } = require('child_process');
              const child = spawn('wscript.exe', [updaterVbsPath], {
                detached: true,
                stdio: 'ignore',
                windowsHide: true
              });
              child.unref();
              
              resolve();
              (app as any).isQuitting = true;
              app.quit();
            } else {
              const { shell } = require('electron');
              shell.openPath(installerPath).then((errStr: string) => {
                if (errStr) {
                  reject(new Error(errStr));
                } else {
                  resolve();
                  (app as any).isQuitting = true;
                  app.quit();
                }
              }).catch(reject);
            }
          } catch (err) {
            reject(err);
          }
        });
        
        fileStream.on('error', (err) => {
          reject(err);
        });
      });
      
      request.on('error', (err) => {
        reject(err);
      });
      
      request.end();
    });
  });

  ipcMain.handle('gpg:list-keys', async () => {
    return new Promise((resolve) => {
      const { exec } = require('child_process');
      exec('gpg --list-keys --with-colons', (err: any, stdout: string, stderr: string) => {
        if (err) {
          console.error('Failed to run gpg --list-keys:', err, stderr);
          resolve([]);
          return;
        }

        const keys: Array<{ keyId: string; uid: string }> = [];
        const seenKeys = new Set<string>();
        let currentKeyId = '';

        const lines = stdout.split('\n');
        for (const line of lines) {
          const parts = line.split(':');
          const type = parts[0];
          if (type === 'pub') {
            currentKeyId = parts[4] || '';
          } else if (type === 'uid' && currentKeyId) {
            const uid = parts[9] || '';
            if (uid && !seenKeys.has(currentKeyId)) {
              seenKeys.add(currentKeyId);
              keys.push({ keyId: currentKeyId, uid });
            }
          }
        }
        resolve(keys);
      });
    });
  });

  ipcMain.handle('gpg:check', async () => {
    const { execFile } = require('child_process');
    const runGpg = (args: string[]): Promise<{ stdout: string; stderr: string; err: any }> =>
      new Promise((resolve) => {
        execFile('gpg', args, { timeout: 10000 }, (err: any, stdout: string, stderr: string) => {
          resolve({ stdout: stdout || '', stderr: stderr || '', err });
        });
      });

    const versionRes = await runGpg(['--version']);
    if (versionRes.err) {
      return {
        available: false,
        secretKeyCount: 0,
        publicKeyCount: 0,
        error: versionRes.err.message || 'GPG binary not found or failed to execute.',
      };
    }

    const firstLine = versionRes.stdout.split(/\r?\n/)[0]?.trim() || '';
    const pubRes = await runGpg(['--list-keys', '--with-colons']);
    const secRes = await runGpg(['--list-secret-keys', '--with-colons']);

    const countKeys = (output: string, prefix: string): number =>
      output
        .split(/\r?\n/)
        .filter((line) => line.startsWith(`${prefix}:`)).length;

    return {
      available: true,
      version: firstLine,
      publicKeyCount: pubRes.err ? 0 : countKeys(pubRes.stdout, 'pub'),
      secretKeyCount: secRes.err ? 0 : countKeys(secRes.stdout, 'sec'),
    };
  });

  ipcMain.handle('gpg:sign', async (_, payload: string) => {
    return new Promise<string>((resolve, reject) => {
      const { spawn } = require('child_process');
      const child = spawn('gpg', ['--clearsign', '--yes']);
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { child.kill(); } catch {}
          reject(new Error('GPG operation timed out. Check if pinentry or your hardware key is waiting for confirmation.'));
        }
      }, 45000);

      let stdout = '';
      let stderr = '';

      child.stdout.on('data', (data: any) => {
        stdout += data.toString();
      });

      child.stderr.on('data', (data: any) => {
        stderr += data.toString();
      });

      child.on('error', (err: any) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`GPG signing failed to start: ${err.message || String(err)}`));
        }
      });

      child.on('close', (code: number) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (code === 0) {
          resolve(stdout);
        } else {
          reject(new Error(`GPG signing failed (exit code ${code}): ${stderr.trim()}`));
        }
      });

      child.stdin.write(payload);
      child.stdin.end();
    });
  });

  ipcMain.handle('gpg:sign-detached', async (_, payloadBase64: string) => {
    return new Promise<string>((resolve, reject) => {
      const { spawn } = require('child_process');
      const child = spawn('gpg', ['--detach-sign', '--armor', '--yes']);
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { child.kill(); } catch {}
          reject(new Error('GPG operation timed out. Check if pinentry or your hardware key is waiting for confirmation.'));
        }
      }, 45000);

      let stdout = '';
      let stderr = '';

      child.stdout.on('data', (data: any) => {
        stdout += data.toString();
      });

      child.stderr.on('data', (data: any) => {
        stderr += data.toString();
      });

      child.on('error', (err: any) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`GPG detached signing failed to start: ${err.message || String(err)}`));
        }
      });

      child.on('close', (code: number) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (code === 0) {
          resolve(stdout);
        } else {
          reject(new Error(`GPG detached signing failed (exit code ${code}): ${stderr.trim()}`));
        }
      });

      child.stdin.write(Buffer.from(payloadBase64, 'base64'));
      child.stdin.end();
    });
  });

  ipcMain.handle('gpg:encrypt', async (_, payloadBase64: string, recipientKeyId: string) => {
    return new Promise<string>((resolve, reject) => {
      const { spawn } = require('child_process');
      const child = spawn('gpg', [
        '--encrypt',
        '--armor',
        '--recipient', recipientKeyId,
        '--trust-model', 'always',
        '--batch',
        '--no-tty',
        '--yes'
      ]);
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          try { child.kill(); } catch {}
          reject(new Error('GPG operation timed out. Check if pinentry or your hardware key is waiting for confirmation.'));
        }
      }, 45000);

      let stdout = '';
      let stderr = '';

      child.stdout.on('data', (data: any) => {
        stdout += data.toString();
      });

      child.stderr.on('data', (data: any) => {
        stderr += data.toString();
      });

      child.on('error', (err: any) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(new Error(`GPG encryption failed to start: ${err.message || String(err)}`));
        }
      });

      child.on('close', (code: number) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (code === 0) {
          resolve(stdout);
        } else {
          reject(new Error(`GPG encryption failed (exit code ${code}): ${stderr.trim()}`));
        }
      });

      child.stdin.write(Buffer.from(payloadBase64, 'base64'));
      child.stdin.end();
    });
  });

  ipcMain.handle('gpg:read-file-base64', async (_, filePath: string) => {
    const fs = require('fs');
    return fs.readFileSync(filePath, 'base64');
  });
}

// App lifecycle
app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);
  currentConfig = loadConfig();

  const useDevServer = await checkDevServer();

  if (isPinentryOnly) {
    createPinentryWindow(useDevServer);
    ipcMain.handle('config:load', async () => currentConfig);
    ipcMain.handle('pinentry:get-active', async () => activePinentryRequest);
    ipcMain.handle('pinentry:respond', async (_, response: PinentryResponse) => {
      const resolve = pendingPinentryResolve;
      pendingPinentryResolve = null;
      activePinentryRequest = null;
      if (pinentryWindow && !pinentryWindow.isDestroyed()) {
        pinentryWindow.hide();
      }
      if (resolve) {
        resolve(response);
      }
      resetPinentryIdleTimer();
    });

    const runtimePath = pinentryRuntimeArg || getPinentryRuntimePath();
    pinentryServer = new PinentryServer({
      runtimeFilePath: runtimePath,
      onPrompt: (req) => showPinentryPrompt(req),
      onShutdown: () => quitApp(),
    });
    try {
      await pinentryServer.start();
    } catch (err) {
      console.error('Failed to start pinentry-only server:', err);
      quitApp();
      return;
    }
    resetPinentryIdleTimer();
    return;
  }

  if (currentConfig.gopass_core.executable_path) {
    setGopassPath(currentConfig.gopass_core.executable_path);
  }
  applyLoginSettings(currentConfig);

  createTray();
  createQuickAccessWindow(useDevServer);
  createDashboardWindow(useDevServer);
  createPwgenWindow(useDevServer);
  createPinentryWindow(useDevServer);
  registerGlobalShortcut();
  setupIpcHandlers();

  if (!process.env.VITEST && process.env.E2E_TEST !== 'true') {
    pinentryServer = new PinentryServer({
      runtimeFilePath: getPinentryRuntimePath(),
      onPrompt: (req) => showPinentryPrompt(req),
    });
    pinentryServer.start().catch((err) => {
      console.error('Failed to start pinentry IPC server:', err);
    });

    reconcilePinentry(currentConfig, {
      appVersion: app.getVersion(),
      isPackaged: app.isPackaged,
      resourcesPath: process.resourcesPath,
      appPath: app.getAppPath(),
    })
      .then((result) => {
        if (result.configChanged) {
          saveConfig(currentConfig);
          dashboardWindow?.webContents.send('config:changed', currentConfig);
        }
      })
      .catch((err) => {
        console.error('Failed to reconcile Void pinentry:', err);
      });
  }

  // Handle OS theme changes dynamically
  nativeTheme.on('updated', () => {
    if (currentConfig.theme.mode === 'system') {
      updateAppIcons();
    }
  });

  // Notify renderer on OS wake/resume so Void Drop can re-establish signaling
  if (powerMonitor && typeof powerMonitor.on === 'function') {
    powerMonitor.on('resume', () => {
      if (dashboardWindow && !dashboardWindow.isDestroyed()) {
        dashboardWindow.webContents.send('system:resume');
      }
    });
  }

  // If enabled in configurations or just updated, show dashboard on startup (defaults to true)
  const isPostUpdate = process.argv.includes('--post-update');
  if (currentConfig.application.show_dashboard_on_startup || isPostUpdate) {
    showDashboard();
  }
});

app.on('will-quit', () => {
  globalShortcut.unregisterAll();
  if (pinentryIdleTimer) {
    clearTimeout(pinentryIdleTimer);
    pinentryIdleTimer = null;
  }
  if (pinentryServer) {
    pinentryServer.stop().catch(() => {});
    pinentryServer = null;
  }
});

app.on('window-all-closed', () => {
  // Overridden to keep running in tray
  if (process.platform !== 'darwin') {
    // Keep alive for tray persistence
  }
});

// Clean exit handler
