import type { BrowserWindow, Session } from 'electron';
import * as path from 'path';
import { pathToFileURL } from 'url';

export const DEV_SERVER_ORIGIN = 'http://localhost:5173';
export const DEV_SERVER_WS_ORIGIN = 'ws://localhost:5173';

export interface CspOptions {
  isDev: boolean;
}

export interface NavigationGuardOptions {
  isDev: boolean;
  allowedFilePath?: string;
}

/**
 * Builds the Content-Security-Policy header string for production or development.
 */
export function buildContentSecurityPolicy(options: CspOptions): string {
  if (options.isDev) {
    return [
      `default-src 'self' ${DEV_SERVER_ORIGIN}`,
      `script-src 'self' 'unsafe-inline' ${DEV_SERVER_ORIGIN}`,
      `style-src 'self' 'unsafe-inline' ${DEV_SERVER_ORIGIN}`,
      `img-src 'self' data: blob: ${DEV_SERVER_ORIGIN}`,
      `font-src 'self' data: ${DEV_SERVER_ORIGIN}`,
      `connect-src 'self' https: wss: ${DEV_SERVER_ORIGIN} ${DEV_SERVER_WS_ORIGIN}`,
      `worker-src 'self' blob:`,
      `object-src 'none'`,
      `frame-src 'none'`,
      `base-uri 'self'`,
      `form-action 'none'`,
    ].join('; ') + ';';
  }

  return [
    `default-src 'self'`,
    `script-src 'self'`,
    `style-src 'self' 'unsafe-inline'`,
    `img-src 'self' data: blob:`,
    `font-src 'self' data:`,
    `connect-src 'self' https: wss:`,
    `worker-src 'self' blob:`,
    `object-src 'none'`,
    `frame-src 'none'`,
    `base-uri 'self'`,
    `form-action 'none'`,
  ].join('; ') + ';';
}

/**
 * Validates and normalizes an external URL, permitting strictly http:, https:, and mailto:.
 * Returns the canonical URL string or null if invalid or disallowed.
 */
export function parseSafeExternalUrl(rawUrl: string): string | null {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return null;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (
      parsed.protocol === 'https:' ||
      parsed.protocol === 'http:' ||
      parsed.protocol === 'mailto:'
    ) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Checks whether an in-window navigation URL is allowed to proceed.
 * Permits the local app bundle (file://) and, in dev mode only, the Vite dev server origin.
 */
export function isAllowedNavigationUrl(rawUrl: string, options: NavigationGuardOptions): boolean {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol === 'file:') {
    if (!options.allowedFilePath) {
      return true;
    }
    try {
      const expectedUrl = pathToFileURL(path.resolve(options.allowedFilePath));
      const actualPath = decodeURIComponent(parsed.pathname);
      const expectedPath = decodeURIComponent(expectedUrl.pathname);
      if (process.platform === 'win32') {
        return actualPath.toLowerCase() === expectedPath.toLowerCase();
      }
      return actualPath === expectedPath;
    } catch {
      return false;
    }
  }

  if (options.isDev && parsed.origin === DEV_SERVER_ORIGIN) {
    return true;
  }

  return false;
}

/**
 * Attaches popup-denial and navigation lockdown handlers to a BrowserWindow.
 */
export function attachWindowNavigationGuards(
  win: Pick<BrowserWindow, 'webContents'>,
  options: NavigationGuardOptions
): void {
  const wc = win?.webContents;
  if (!wc) return;

  if (typeof wc.setWindowOpenHandler === 'function') {
    wc.setWindowOpenHandler(() => ({ action: 'deny' }));
  }

  if (typeof wc.on === 'function') {
    wc.on('will-navigate', (event, url) => {
      if (!isAllowedNavigationUrl(url, options)) {
        event.preventDefault();
      }
    });
  }
}

/**
 * Installs a response header interceptor on the given Electron session to enforce
 * the strict Content-Security-Policy on all responses, including file:// loads.
 */
export function installCspHeaderHandler(
  targetSession: Pick<Session, 'webRequest'> | undefined | null,
  options: CspOptions
): void {
  if (!targetSession?.webRequest || typeof targetSession.webRequest.onHeadersReceived !== 'function') {
    return;
  }

  const csp = buildContentSecurityPolicy(options);

  targetSession.webRequest.onHeadersReceived((details, callback) => {
    const responseHeaders: Record<string, string | string[]> = {};
    if (details.responseHeaders) {
      for (const [key, value] of Object.entries(details.responseHeaders)) {
        if (key.toLowerCase() !== 'content-security-policy') {
          responseHeaders[key] = value;
        }
      }
    }
    responseHeaders['Content-Security-Policy'] = [csp];
    callback({ responseHeaders });
  });
}
