import { app, BrowserWindow, globalShortcut, ipcMain, Tray, Menu, nativeImage, net, nativeTheme, clipboard, dialog, screen, powerMonitor, session, shell, safeStorage } from 'electron';
import * as path from 'path';
import {
  attachWindowNavigationGuards,
  installCspHeaderHandler,
  parseSafeExternalUrl,
} from './securityCsp';
import {
  initVelopackApp,
  resolveStableExePath,
  shouldShowDashboardOnStartup,
  wasLaunchedAfterVelopackUpdate,
  VoidUpdater,
  UpdateStatus,
} from './updater';

// Must run before any other Electron startup logic so Velopack can intercept install/update hooks.
initVelopackApp();

import { loadConfig, saveConfig, sanitizeVoidDropsForDisk, AppConfig, VoidDropRecord } from './config';
import { FileTokenStore } from './fileTokenStore';
import { VoidDropRamStore } from './voidDropStore';
import type { QuickCreateDraft, DashboardAction } from '../renderer/utils/quickCreate';
import { PinentryServer, PinentryRequest, PinentryResponse } from './pinentryServer';
import {
  reconcilePinentry,
  getPinentryStatus,
  testPinentry,
  getPinentryRuntimePath,
} from './pinentryInstaller';
import { runSecurityPostureAudit } from './securityPosture';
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
import { ClipboardSecurityManager, extractSecretField, SecretField } from './clipboardSecurity';
import { VaultRegistry } from './core/vaultRegistry';
import type { AccessContext, VaultEntry } from './core/types';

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
let quickCreateWindow: BrowserWindow | null = null;
let pendingQuickCreateDraft: QuickCreateDraft | null = null;
let dashboardWindow: BrowserWindow | null = null;
let dashboardReady = false;
let pendingShowDashboard = false;
let pendingDashboardAction: DashboardAction | null = null;
let pwgenWindow: BrowserWindow | null = null;
let pinentryWindow: BrowserWindow | null = null;
let pinentryServer: PinentryServer | null = null;
let pendingPinentryResolve: ((res: PinentryResponse) => void) | null = null;
let activePinentryRequest: PinentryRequest | null = null;
let splashWindow: BrowserWindow | null = null;
let splashReadyPromise: Promise<void> | null = null;
let tray: Tray | null = null;
let currentConfig: AppConfig;
const voidUpdater = new VoidUpdater();
const fileTokenStore = new FileTokenStore();
const MAX_BINARY_SECRET_SIZE_BYTES = 50 * 1024 * 1024; // 50 MB
const voidDropRamStore = new VoidDropRamStore();
const vaultRegistry = new VaultRegistry();

function broadcastVoidDropsChanged() {
  if (dashboardWindow && !dashboardWindow.isDestroyed()) {
    dashboardWindow.webContents.send('void-drop:changed', voidDropRamStore.list());
  }
}

function purgeVolatileVoidDrops() {
  const cleared = voidDropRamStore.clearAll();
  if (cleared > 0) {
    broadcastVoidDropsChanged();
  }
}

function broadcastUpdateStatus(status: UpdateStatus) {
  const targets = [splashWindow, dashboardWindow];
  for (const win of targets) {
    if (win && !win.isDestroyed()) {
      win.webContents.send('gopass:update:status', status);
      if (typeof status.progress === 'number') {
        win.webContents.send('gopass:update:progress', { progress: status.progress });
      }
    }
  }
}

voidUpdater.onStatusChange((status) => {
  broadcastUpdateStatus(status);
});

const isPinentryOnly = process.argv.includes('--pinentry-only');
const pinentryRuntimeArg =
  process.argv.find(a => a.startsWith('--pinentry-runtime='))?.slice('--pinentry-runtime='.length) || '';
let pinentryIdleTimer: NodeJS.Timeout | null = null;

// Isolate dev Chromium userData so `npx electron .` can run alongside an installed Void in the tray
// without colliding on %APPDATA%\void-desktop cache locks.
if (!app.isPackaged && !isPinentryOnly && process.env.E2E_TEST !== 'true' && process.env.VITEST !== 'true') {
  if (typeof app.getPath === 'function' && typeof app.setPath === 'function') {
    app.setPath('userData', path.join(app.getPath('appData'), 'void-desktop-dev'));
  }
}

// Enforce a single running instance so multiple tray copies cannot coexist.
let hasSingleInstanceLock = true;
if (!isPinentryOnly && process.env.E2E_TEST !== 'true' && process.env.VITEST !== 'true') {
  const gotTheLock = typeof app.requestSingleInstanceLock === 'function'
    ? app.requestSingleInstanceLock()
    : true;
  if (!gotTheLock) {
    hasSingleInstanceLock = false;
    app.quit();
  } else {
    app.on('second-instance', () => {
      showDashboard();
    });
  }
}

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
  if (quickCreateWindow) {
    quickCreateWindow.setIcon(nativeImage.createFromPath(winIconPath));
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
  if (quickCreateWindow && !quickCreateWindow.isDestroyed()) {
    quickCreateWindow.setContentProtection(protect);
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
    { label: 'Quick Create', click: () => showQuickCreate() },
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

function getAllowedAppIndexPath(): string {
  return path.resolve(__dirname, '../../dist/index.html');
}

function applyWindowSecurityGuards(win: BrowserWindow, useDevServer: boolean) {
  attachWindowNavigationGuards(win, {
    isDev: useDevServer && !app.isPackaged,
    allowedFilePath: getAllowedAppIndexPath(),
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
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(quickAccessWindow, useDevServer);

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

function createQuickCreateWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  quickCreateWindow = new BrowserWindow({
    width: 560,
    height: 385,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: false,
    transparent: true,
    title: 'Void — Quick Create',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(quickCreateWindow, useDevServer);
  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/quick-create';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/quick-create`;

  if (useDevServer && !app.isPackaged) {
    quickCreateWindow.loadURL(devServerUrl);
  } else {
    quickCreateWindow.loadURL(localFilePath);
  }

  // Intentionally persistent: do NOT hide on blur so users can click back to their browser.
  quickCreateWindow.on('close', (e) => {
    if (!(app as any).isQuitting && process.env.E2E_TEST !== 'true') {
      e.preventDefault();
      quickCreateWindow?.hide();
    }
    return false;
  });
}

function createDashboardWindow(useDevServer: boolean) {
  dashboardReady = false;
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
      sandbox: true,
      backgroundThrottling: false
    }
  });

  applyWindowSecurityGuards(dashboardWindow, useDevServer);

  dashboardWindow.once('ready-to-show', () => {
    dashboardReady = true;
    if (pendingShowDashboard) {
      pendingShowDashboard = false;
      showDashboard();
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

function createSplashWindow(useDevServer: boolean, isPreview = false): BrowserWindow {
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.show();
    splashWindow.focus();
    if (!splashReadyPromise) {
      splashReadyPromise = Promise.resolve();
    }
    return splashWindow;
  }

  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  const win = new BrowserWindow({
    width: 340,
    height: 380,
    frame: false,
    transparent: true,
    resizable: false,
    maximizable: false,
    minimizable: false,
    center: true,
    show: false,
    skipTaskbar: !isPreview,
    alwaysOnTop: isPreview,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  splashWindow = win;
  applyWindowSecurityGuards(win, useDevServer);

  let resolveReady!: () => void;
  let readySettled = false;
  let safetyTimer: NodeJS.Timeout | null = null;
  const markSplashReady = () => {
    if (readySettled) return;
    readySettled = true;
    if (safetyTimer) {
      clearTimeout(safetyTimer);
      safetyTimer = null;
    }
    resolveReady();
  };

  splashReadyPromise = new Promise<void>((resolve) => {
    resolveReady = resolve;
  });
  safetyTimer = setTimeout(markSplashReady, 2000);

  const devServerUrl = 'http://localhost:5173/#/splash';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/splash`;

  if (useDevServer && !app.isPackaged) {
    win.loadURL(devServerUrl);
  } else {
    win.loadURL(localFilePath);
  }

  win.once('ready-to-show', () => {
    if (splashWindow === win && !win.isDestroyed()) {
      win.show();
    }
    markSplashReady();
  });

  win.on('closed', () => {
    if (splashWindow === win) {
      splashWindow = null;
      splashReadyPromise = null;
    }
    markSplashReady();
  });

  return win;
}

function closeSplashWindow() {
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.close();
  }
  splashWindow = null;
  splashReadyPromise = null;
}

async function prepareSplashForUpdateRestart() {
  const windowsToHide = [dashboardWindow, quickAccessWindow, quickCreateWindow, pwgenWindow];
  for (const win of windowsToHide) {
    if (win && !win.isDestroyed() && win.isVisible()) {
      win.hide();
    }
  }
  const useDevServer = await checkDevServer();
  createSplashWindow(useDevServer, true);
  if (splashReadyPromise) {
    await splashReadyPromise;
  }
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
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(pwgenWindow, useDevServer);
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

const PINENTRY_WINDOW_WIDTH = 460;
const PINENTRY_DEFAULT_HEIGHT = 360;
const PINENTRY_MIN_HEIGHT = 180;
const PINENTRY_MAX_HEIGHT_FALLBACK = 760;

function createPinentryWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  pinentryWindow = new BrowserWindow({
    width: PINENTRY_WINDOW_WIDTH,
    height: PINENTRY_DEFAULT_HEIGHT,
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
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(pinentryWindow, useDevServer);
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

function resizePinentryWindow(height: number) {
  if (!pinentryWindow || pinentryWindow.isDestroyed()) return;
  if (!Number.isFinite(height)) return;

  const bounds = pinentryWindow.getBounds();
  let workArea: Electron.Rectangle | null = null;
  try {
    const display =
      typeof screen.getDisplayMatching === 'function'
        ? screen.getDisplayMatching(bounds)
        : screen.getDisplayNearestPoint({ x: bounds.x, y: bounds.y });
    workArea = display?.workArea ?? null;
  } catch {
    workArea = null;
  }

  const maxHeight = workArea
    ? Math.max(PINENTRY_DEFAULT_HEIGHT, workArea.height - 40)
    : PINENTRY_MAX_HEIGHT_FALLBACK;
  const clamped = Math.max(PINENTRY_MIN_HEIGHT, Math.min(maxHeight, Math.round(height)));

  if (bounds.height !== clamped) {
    let nextY = Math.round(bounds.y - (clamped - bounds.height) / 2);
    if (workArea) {
      const minY = workArea.y;
      const maxY = Math.max(minY, workArea.y + workArea.height - clamped);
      nextY = Math.max(minY, Math.min(maxY, nextY));
    }
    pinentryWindow.setResizable(true);
    pinentryWindow.setBounds({
      x: bounds.x,
      y: nextY,
      width: PINENTRY_WINDOW_WIDTH,
      height: clamped,
    });
    pinentryWindow.setResizable(false);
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

function showQuickCreate(draft?: QuickCreateDraft) {
  if (quickAccessWindow && !quickAccessWindow.isDestroyed() && quickAccessWindow.isVisible()) {
    quickAccessWindow.hide();
  }
  if (!quickCreateWindow || quickCreateWindow.isDestroyed()) return;

  pendingQuickCreateDraft = draft || {};
  const win = quickCreateWindow;

  const deliver = () => {
    if (win.isDestroyed()) return;
    centerWindowOnCursorDisplay(win);
    win.webContents.send('quick-create:show', pendingQuickCreateDraft);
    win.show();
    win.focus();
  };

  if (win.webContents.isLoading && win.webContents.isLoading()) {
    win.webContents.once('did-finish-load', deliver);
  } else {
    deliver();
  }
}

function showDashboard(action?: DashboardAction) {
  if (action) {
    pendingDashboardAction = action;
  }
  if (!dashboardWindow || dashboardWindow.isDestroyed()) return;
  if (!dashboardReady && process.env.VITEST !== 'true' && process.env.E2E_TEST !== 'true') {
    pendingShowDashboard = true;
    return;
  }
  if (dashboardWindow.isMinimized()) {
    dashboardWindow.restore();
  }
  dashboardWindow.show();
  if (typeof dashboardWindow.moveTop === 'function') {
    dashboardWindow.moveTop();
  }
  dashboardWindow.focus();
  if (process.platform === 'darwin' && typeof app.focus === 'function') {
    app.focus({ steal: true });
  }
  // Force window to foreground (bypasses OS focus-stealing prevention during silent updater relaunches)
  dashboardWindow.setAlwaysOnTop(true);
  dashboardWindow.setAlwaysOnTop(false);

  if (pendingDashboardAction) {
    const actionToSend = pendingDashboardAction;
    pendingDashboardAction = null;
    dashboardWindow.webContents.send('dashboard:action', actionToSend);
  }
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
  voidUpdater.applyUpdateOnQuitIfPending();
  app.quit();
}

function applyLoginSettings(config: AppConfig) {
  try {
    if (app.isPackaged) {
      app.setLoginItemSettings({
        openAtLogin: config.application.start_at_login,
        path: resolveStableExePath(app.getPath('exe')),
      });
    }
  } catch (err) {
    console.error('Failed to set login item settings:', err);
  }
}

// Binds IPC signals
const clipboardSecurity = new ClipboardSecurityManager(clipboard);

function getClipboardPurgeDelaySeconds(): number {
  return currentConfig?.application?.clipboard_purge_delay_seconds || 30;
}

function handleSecurityLockOrSuspend() {
  clipboardSecurity.purgeIfOwned();
  vaultRegistry.purgeAllVolatileState();
  if (quickAccessWindow && !quickAccessWindow.isDestroyed() && quickAccessWindow.isVisible()) {
    quickAccessWindow.hide();
  }
  if (pwgenWindow && !pwgenWindow.isDestroyed() && pwgenWindow.isVisible()) {
    pwgenWindow.hide();
  }
  const windowsToPurge = [quickAccessWindow, dashboardWindow, quickCreateWindow, pwgenWindow];
  for (const win of windowsToPurge) {
    if (win && !win.isDestroyed()) {
      win.webContents.send('security:purge-volatile-state');
    }
  }
}

const VALID_ENTRY_TYPES = new Set<string>(['login', 'note', 'binary', 'api_credential', 'key']);

function isTrustedRendererFrameUrl(rawUrl: string | undefined): boolean {
  if (!rawUrl) return true;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'file:') {
      return true;
    }
    if (
      !app.isPackaged &&
      (parsed.origin === 'http://localhost:5173' || parsed.origin === 'http://127.0.0.1:5173')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function buildRendererAccessContext(event?: Electron.IpcMainInvokeEvent): AccessContext {
  if (!event?.sender) {
    return { caller: 'unknown', userInitiated: false };
  }
  const win = BrowserWindow.fromWebContents(event.sender);
  let caller: string = 'unknown';
  if (win && win === dashboardWindow) {
    caller = 'dashboard';
  } else if (win && win === quickAccessWindow) {
    caller = 'quick-access';
  } else if (win && win === quickCreateWindow) {
    caller = 'quick-create';
  } else if (win && win === pwgenWindow) {
    caller = 'pwgen';
  } else if (win && win === pinentryWindow) {
    caller = 'pinentry';
  }
  const frameTrusted = isTrustedRendererFrameUrl(event.senderFrame?.url);
  return {
    caller,
    userInitiated: caller !== 'unknown' && frameTrusted,
  };
}

function assertNonEmptyString(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Invalid ${label}: expected non-empty string.`);
  }
}

function assertOptionalString(value: unknown, label: string): asserts value is string | undefined {
  if (value !== undefined && typeof value !== 'string') {
    throw new Error(`Invalid ${label}: expected string or undefined.`);
  }
}

function assertValidVaultEntry(value: unknown): asserts value is VaultEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Invalid vault entry: expected plain object.');
  }
  const record = value as Record<string, unknown>;
  assertNonEmptyString(record.id, 'entry.id');
  assertNonEmptyString(record.path, 'entry.path');
  if (typeof record.type !== 'string' || !VALID_ENTRY_TYPES.has(record.type)) {
    throw new Error(`Invalid entry.type: ${String(record.type)}`);
  }
}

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

  ipcMain.handle('gopass:quick-create', async (_, secretPath: string, password: string, metadata: Record<string, string>, rawBody: string) => {
    await insertSecret(secretPath, password, metadata, rawBody);
    if (dashboardWindow && !dashboardWindow.isDestroyed()) {
      dashboardWindow.webContents.send('gopass:secrets-changed', secretPath);
    }
    if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
      quickAccessWindow.webContents.send('gopass:secrets-changed', secretPath);
    }
    // Always sync after Quick Create / Instant Create regardless of auto_sync_on_write
    syncSecrets().catch(err => console.error('Sync after quick create failed:', err));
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
    const sanitizedConfig: AppConfig = {
      ...config,
      void_drops: sanitizeVoidDropsForDisk(config.void_drops),
    };
    currentConfig = sanitizedConfig;
    if (sanitizedConfig.gopass_core.executable_path) {
      setGopassPath(sanitizedConfig.gopass_core.executable_path);
    }
    saveConfig(sanitizedConfig);
    voidDropRamStore.setStrictRamOnly(!!sanitizedConfig.void_drop_security?.strict_ram_only);
    registerGlobalShortcut();
    updateAppIcons();
    updateContentProtection();
    applyLoginSettings(sanitizedConfig);

    const pinentrySettingsChanged =
      prevPinentryEnabled !== sanitizedConfig.pinentry?.enabled ||
      prevPinentryLaunch !== sanitizedConfig.pinentry?.launch_when_closed;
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
    quickCreateWindow?.webContents.send('config:changed', currentConfig);
    pwgenWindow?.webContents.send('config:changed', currentConfig);
    dashboardWindow?.webContents.send('config:changed', currentConfig);
    pinentryWindow?.webContents.send('config:changed', currentConfig);
    if (splashWindow && !splashWindow.isDestroyed()) {
      splashWindow.webContents.send('config:changed', currentConfig);
    }
  });

  // Volatile RAM-only Void Drop store IPC handlers
  ipcMain.handle('void-drop:list', async () => {
    const purged = voidDropRamStore.purgeExpired();
    if (purged.length > 0) {
      broadcastVoidDropsChanged();
    }
    return voidDropRamStore.list();
  });

  ipcMain.handle('void-drop:upsert', async (_, record: VoidDropRecord, fileBytesBase64?: string) => {
    const stored = voidDropRamStore.upsert(record, fileBytesBase64);
    broadcastVoidDropsChanged();
    return stored;
  });

  ipcMain.handle('void-drop:update', async (_, sessionId: string, patch: Partial<VoidDropRecord>) => {
    const updated = voidDropRamStore.update(sessionId, patch);
    if (updated) {
      broadcastVoidDropsChanged();
    }
    return updated ?? null;
  });

  ipcMain.handle('void-drop:consume', async (_, sessionId: string) => {
    const result = voidDropRamStore.consume(sessionId);
    if (result) {
      broadcastVoidDropsChanged();
    }
    return result ?? null;
  });

  ipcMain.handle('void-drop:remove', async (_, sessionId: string) => {
    const removed = voidDropRamStore.remove(sessionId);
    if (removed) {
      broadcastVoidDropsChanged();
    }
    return removed;
  });

  ipcMain.handle('void-drop:clear', async () => {
    const cleared = voidDropRamStore.clearAll();
    broadcastVoidDropsChanged();
    return cleared;
  });

  ipcMain.handle('void-drop:get-file-bytes', async (_, sessionId: string) => {
    return voidDropRamStore.getFileBytesBase64(sessionId);
  });

  ipcMain.handle('pinentry:get-active', async () => {
    return activePinentryRequest;
  });

  ipcMain.handle('pinentry:resize', async (_, height: number) => {
    resizePinentryWindow(height);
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

  ipcMain.handle('security:posture-audit', async () => {
    return runSecurityPostureAudit(currentConfig);
  });

  ipcMain.handle('win:hide-quick-access', async () => {
    quickAccessWindow?.hide();
  });

  ipcMain.handle('win:open-quick-create', async (_, draft?: QuickCreateDraft) => {
    showQuickCreate(draft);
  });

  ipcMain.handle('win:hide-quick-create', async () => {
    quickCreateWindow?.hide();
  });

  ipcMain.handle('win:resize-quick-create', async (_, height: number) => {
    if (!quickCreateWindow || quickCreateWindow.isDestroyed()) return;
    if (!Number.isFinite(height)) return;
    const clamped = Math.max(280, Math.min(620, Math.round(height)));
    const bounds = quickCreateWindow.getBounds();
    if (bounds.height !== clamped) {
      quickCreateWindow.setResizable(true);
      quickCreateWindow.setBounds({ ...bounds, height: clamped });
      quickCreateWindow.setResizable(false);
    }
  });

  ipcMain.handle('quick-create:get-draft', async () => {
    return pendingQuickCreateDraft;
  });

  ipcMain.handle('win:open-dashboard', async (_, action?: DashboardAction) => {
    showDashboard(action);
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
    let buffer: Buffer | null = null;
    try {
      buffer = await executeGopassBinary(['cat', secretPath]);
      if (buffer.length > MAX_BINARY_SECRET_SIZE_BYTES) {
        throw new Error(
          `Binary secret exceeds maximum allowed size (${MAX_BINARY_SECRET_SIZE_BYTES} bytes).`
        );
      }
      return buffer.toString('base64');
    } catch (err) {
      console.error('Binary read failed:', err);
      throw err;
    } finally {
      if (buffer) {
        buffer.fill(0);
      }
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

  ipcMain.handle('shell:open-external', async (_, rawUrl: string): Promise<boolean> => {
    const safeUrl = parseSafeExternalUrl(rawUrl);
    if (!safeUrl) {
      return false;
    }
    await shell.openExternal(safeUrl);
    return true;
  });

  ipcMain.handle('clipboard:write', async (_, text: string, isPassword?: boolean) => {
    await clipboardSecurity.write(text, {
      isSecret: !!isPassword,
      purgeDelaySeconds: getClipboardPurgeDelaySeconds(),
    });
  });

  ipcMain.handle('vault:copy-field', async (_, secretPath: string, field: SecretField) => {
    if (field !== 'password' && field !== 'username' && field !== 'totp') {
      throw new Error(`Unsupported secret field: ${String(field)}`);
    }
    const data = await showSecret(secretPath);
    const value = extractSecretField(data, field);
    if (!value) {
      return { ok: true, copied: false };
    }
    await clipboardSecurity.write(value, {
      isSecret: field !== 'username',
      purgeDelaySeconds: getClipboardPurgeDelaySeconds(),
    });
    return { ok: true, copied: true };
  });

  ipcMain.handle('vault:list-vaults', async () => {
    return vaultRegistry.listVaults();
  });

  ipcMain.handle('vault:list', async (_, vaultId?: string) => {
    assertOptionalString(vaultId, 'vaultId');
    return vaultRegistry.listEntries(vaultId);
  });

  ipcMain.handle('vault:get', async (event, vaultId: string, id: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(id, 'entry id');
    const ctx = buildRendererAccessContext(event);
    return vaultRegistry.getEntry(vaultId, id, ctx);
  });

  ipcMain.handle('vault:put', async (event, vaultId: string, entry: VaultEntry) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertValidVaultEntry(entry);
    const ctx = buildRendererAccessContext(event);
    await vaultRegistry.putEntry(vaultId, entry, ctx);
  });

  ipcMain.handle('vault:delete', async (event, vaultId: string, id: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(id, 'entry id');
    const ctx = buildRendererAccessContext(event);
    await vaultRegistry.deleteEntry(vaultId, id, ctx);
  });

  ipcMain.handle('vault:sync', async (_, vaultId?: string) => {
    assertOptionalString(vaultId, 'vaultId');
    await vaultRegistry.sync(vaultId);
  });

  ipcMain.handle('vault:recipients', async (_, vaultId: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    return vaultRegistry.getRecipients(vaultId);
  });

  ipcMain.handle('vault:pwgen', async (_, argsStr?: string) => {
    assertOptionalString(argsStr, 'argsStr');
    const args = (argsStr ?? '').split(/\s+/).filter(Boolean);
    return generatePassword(args);
  });

  ipcMain.handle('gopass:version', async () => {
    return app.getVersion();
  });

  ipcMain.handle('gopass:update:check', async () => {
    const status = await voidUpdater.checkForUpdates(currentConfig);
    return {
      updateAvailable: status.phase === 'available' || status.phase === 'ready',
      version: status.targetVersion,
      status,
      error: status.error,
    };
  });

  ipcMain.handle('gopass:update:status', async () => {
    return voidUpdater.getStatus();
  });

  ipcMain.handle('gopass:update:download', async () => {
    return voidUpdater.downloadUpdate(currentConfig);
  });

  ipcMain.handle('gopass:update:apply', async () => {
    await voidUpdater.applyUpdateAndRestart(currentConfig, {
      beforeExit: prepareSplashForUpdateRestart,
    });
  });

  ipcMain.handle('gopass:update:install', async () => {
    const currentStatus = voidUpdater.getStatus();
    if (currentStatus.phase !== 'ready') {
      const downloaded = await voidUpdater.downloadUpdate(currentConfig);
      if (downloaded.phase !== 'ready') {
        throw new Error(downloaded.error || downloaded.message || 'Update download failed');
      }
    }
    await voidUpdater.applyUpdateAndRestart(currentConfig, {
      beforeExit: prepareSplashForUpdateRestart,
    });
  });

  ipcMain.handle('gopass:update:preview-splash', async () => {
    const useDevServer = await checkDevServer();
    createSplashWindow(useDevServer, true);
    try {
      await voidUpdater.runSplashPreview();
    } finally {
      closeSplashWindow();
    }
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

  ipcMain.handle('file-token:select', async (event) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return null;
    const result = await dialog.showOpenDialog(window, {
      properties: ['openFile'],
    });
    if (result.canceled || !result.filePaths?.[0]) return null;
    return fileTokenStore.registerFile(result.filePaths[0]);
  });

  ipcMain.handle('file-token:read-base64', async (_, token: string) => {
    return fileTokenStore.readBase64(token);
  });

  ipcMain.handle('file-token:release', async (_, token: string) => {
    fileTokenStore.release(token);
  });
}

// App lifecycle
if (hasSingleInstanceLock) {
app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);
  currentConfig = loadConfig();

  if (!isPinentryOnly) {
    voidDropRamStore.configurePersistence({
      persistenceFilePath: path.join(app.getPath('userData'), 'void-drops.enc'),
      safeStorage,
      strictRamOnly: !!currentConfig.void_drop_security?.strict_ram_only,
    });
    voidDropRamStore.hydrateFromDisk();
  }

  const useDevServer = await checkDevServer();

  installCspHeaderHandler(session?.defaultSession, {
    isDev: useDevServer && !app.isPackaged,
  });

  if (isPinentryOnly) {
    createPinentryWindow(useDevServer);
    ipcMain.handle('config:load', async () => currentConfig);
    ipcMain.handle('pinentry:get-active', async () => activePinentryRequest);
    ipcMain.handle('pinentry:resize', async (_, height: number) => {
      resizePinentryWindow(height);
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

  const showSplash = process.env.E2E_TEST !== 'true' && process.env.VITEST !== 'true';

  setupIpcHandlers();

  // Show the Discord-style boot splash while initializing windows and checking for updates.
  if (showSplash) {
    createSplashWindow(useDevServer);
  }
  createTray();
  createQuickAccessWindow(useDevServer);
  createQuickCreateWindow(useDevServer);
  createDashboardWindow(useDevServer);
  createPwgenWindow(useDevServer);
  createPinentryWindow(useDevServer);
  registerGlobalShortcut();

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

  // Notify renderer on OS wake/resume so Void Drop can re-establish signaling,
  // and purge sensitive clipboard/volatile state on lock-screen or suspend.
  // Only purge active Void Drops on lock/suspend when the user opts into purge_on_lock_or_suspend.
  if (powerMonitor && typeof powerMonitor.on === 'function') {
    powerMonitor.on('resume', () => {
      if (dashboardWindow && !dashboardWindow.isDestroyed()) {
        dashboardWindow.webContents.send('system:resume');
      }
    });
    powerMonitor.on('lock-screen', () => {
      handleSecurityLockOrSuspend();
      if (currentConfig?.void_drop_security?.purge_on_lock_or_suspend === true) {
        purgeVolatileVoidDrops();
      }
    });
    powerMonitor.on('suspend', () => {
      handleSecurityLockOrSuspend();
      if (currentConfig?.void_drop_security?.purge_on_lock_or_suspend === true) {
        purgeVolatileVoidDrops();
      }
    });
  }

  // Always surface the Dashboard after an update (even when show_dashboard_on_startup is false):
  // covers --post-update relaunches, Velopack onRestarted/onFirstRun hooks, and Apply-on-Quit version bumps.
  const currentAppVersion = typeof app.getVersion === 'function' ? app.getVersion() : currentConfig.version;
  const startupReveal = shouldShowDashboardOnStartup({
    showDashboardOnStartup: currentConfig.application.show_dashboard_on_startup,
    argv: process.argv,
    velopackHookTriggered: wasLaunchedAfterVelopackUpdate(),
    previousVersion: currentConfig.version,
    currentVersion: currentAppVersion,
    isPackaged: app.isPackaged,
  });
  const isPostUpdateBoot = Boolean(
    (app.isPackaged &&
      (process.argv.includes('--post-update') ||
        wasLaunchedAfterVelopackUpdate() ||
        startupReveal.versionChanged)) ||
      (voidUpdater.isSimulationMode(currentConfig) && process.argv.includes('--post-update'))
  );

  if (showSplash) {
    const bootResult = await voidUpdater.runBootUpdateCheck(currentConfig, {
      waitForSplashVisible: () => splashReadyPromise ?? Promise.resolve(),
      isPostUpdate: isPostUpdateBoot,
    });
    if (bootResult.shouldRestart) {
      return;
    }
    closeSplashWindow();
  }

  if (startupReveal.versionChanged) {
    currentConfig = { ...currentConfig, version: currentAppVersion };
    saveConfig(currentConfig);
  }
  if (startupReveal.show) {
    showDashboard();
  }
});
}

app.on('before-quit', () => {
  vaultRegistry.purgeAllVolatileState();
  voidDropRamStore.shutdown();
  voidUpdater.applyUpdateOnQuitIfPending();
});

app.on('will-quit', () => {
  vaultRegistry.purgeAllVolatileState();
  voidDropRamStore.shutdown();
  globalShortcut.unregisterAll();
  clipboardSecurity.purgeIfOwned();
  fileTokenStore.clear();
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
