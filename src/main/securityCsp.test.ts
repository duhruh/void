import { describe, it, expect, vi } from 'vitest';
import * as path from 'path';
import { pathToFileURL } from 'url';
import {
  buildContentSecurityPolicy,
  parseSafeExternalUrl,
  isAllowedNavigationUrl,
  attachWindowNavigationGuards,
  installCspHeaderHandler,
  DEV_SERVER_ORIGIN,
} from './securityCsp';

describe('buildContentSecurityPolicy', () => {
  it('builds strict production CSP blocking inline scripts and external script origins', () => {
    const csp = buildContentSecurityPolicy({ isDev: false });
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("script-src 'self';");
    expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/);
    expect(csp).not.toMatch(/script-src[^;]*'unsafe-eval'/);
    expect(csp).not.toContain('localhost:5173');
    expect(csp).toContain("style-src 'self' 'unsafe-inline'");
    expect(csp).toContain("img-src 'self' data: blob:");
    expect(csp).toContain("font-src 'self' data:");
    expect(csp).toContain("connect-src 'self' https: wss:");
    expect(csp).toContain("worker-src 'self' blob:");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-src 'none'");
    expect(csp).toContain("base-uri 'self'");
    expect(csp).toContain("form-action 'none'");
  });

  it('allows Vite dev server origin and ws only in dev mode', () => {
    const csp = buildContentSecurityPolicy({ isDev: true });
    expect(csp).toContain(DEV_SERVER_ORIGIN);
    expect(csp).toContain('ws://localhost:5173');
    expect(csp).toContain("script-src 'self' 'unsafe-inline' http://localhost:5173");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("frame-src 'none'");
    expect(csp).toContain("form-action 'none'");
  });
});

describe('parseSafeExternalUrl', () => {
  it('accepts and normalizes http, https, and mailto URLs', () => {
    expect(parseSafeExternalUrl('https://github.com/duhruh/void')).toBe('https://github.com/duhruh/void');
    expect(parseSafeExternalUrl('http://example.com')).toBe('http://example.com/');
    expect(parseSafeExternalUrl('mailto:test@example.com')).toBe('mailto:test@example.com');
  });

  it('rejects unsafe schemes and invalid inputs', () => {
    expect(parseSafeExternalUrl('javascript:alert(1)')).toBeNull();
    expect(parseSafeExternalUrl('vbscript:msgbox(1)')).toBeNull();
    expect(parseSafeExternalUrl('file:///C:/Windows/System32/calc.exe')).toBeNull();
    expect(parseSafeExternalUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(parseSafeExternalUrl('ms-settings:privacy')).toBeNull();
    expect(parseSafeExternalUrl('')).toBeNull();
    expect(parseSafeExternalUrl('   ')).toBeNull();
    expect(parseSafeExternalUrl('not a url')).toBeNull();
  });
});

describe('isAllowedNavigationUrl', () => {
  const indexPath = path.resolve(__dirname, '../../dist/index.html');
  const indexFileUrl = `${pathToFileURL(indexPath).toString()}#/dashboard`;

  it('allows bundled file:// index.html and blocks other file:// paths', () => {
    expect(isAllowedNavigationUrl(indexFileUrl, { isDev: false, allowedFilePath: indexPath })).toBe(true);
    expect(
      isAllowedNavigationUrl('file:///etc/passwd', { isDev: false, allowedFilePath: indexPath })
    ).toBe(false);
  });

  it('allows localhost:5173 only in dev mode', () => {
    expect(isAllowedNavigationUrl('http://localhost:5173/#/dashboard', { isDev: true })).toBe(true);
    expect(isAllowedNavigationUrl('http://localhost:5173/#/dashboard', { isDev: false })).toBe(false);
  });

  it('blocks external and dangerous navigation targets in both modes', () => {
    for (const isDev of [false, true]) {
      expect(isAllowedNavigationUrl('https://evil.example/phish', { isDev })).toBe(false);
      expect(isAllowedNavigationUrl('http://evil.example', { isDev })).toBe(false);
      expect(isAllowedNavigationUrl('javascript:alert(1)', { isDev })).toBe(false);
      expect(isAllowedNavigationUrl('data:text/html,hi', { isDev })).toBe(false);
    }
  });
});

describe('attachWindowNavigationGuards', () => {
  it('denies all window.open popups and blocks external will-navigate events', () => {
    let openHandler: (() => { action: string }) | undefined;
    let navigateHandler: ((event: { preventDefault: () => void }, url: string) => void) | undefined;

    const mockWin = {
      webContents: {
        setWindowOpenHandler: vi.fn((fn) => {
          openHandler = fn;
        }),
        on: vi.fn((event, fn) => {
          if (event === 'will-navigate') navigateHandler = fn;
        }),
      },
    } as any;

    attachWindowNavigationGuards(mockWin, { isDev: false });

    expect(openHandler).toBeDefined();
    expect(openHandler!()).toEqual({ action: 'deny' });

    expect(navigateHandler).toBeDefined();
    const evilEvent = { preventDefault: vi.fn() };
    navigateHandler!(evilEvent, 'https://evil.example');
    expect(evilEvent.preventDefault).toHaveBeenCalledTimes(1);

    const safeEvent = { preventDefault: vi.fn() };
    navigateHandler!(safeEvent, 'file:///app/dist/index.html#/dashboard');
    expect(safeEvent.preventDefault).not.toHaveBeenCalled();
  });
});

describe('installCspHeaderHandler', () => {
  it('injects strict Content-Security-Policy and replaces any existing CSP header', () => {
    let registeredHandler: ((details: any, cb: (res: any) => void) => void) | undefined;
    const mockSession = {
      webRequest: {
        onHeadersReceived: vi.fn((fn) => {
          registeredHandler = fn;
        }),
      },
    } as any;

    installCspHeaderHandler(mockSession, { isDev: false });
    expect(registeredHandler).toBeDefined();

    const callback = vi.fn();
    registeredHandler!(
      {
        responseHeaders: {
          'content-security-policy': ["default-src *"],
          'X-Test': ['ok'],
        },
      },
      callback
    );

    expect(callback).toHaveBeenCalledTimes(1);
    const { responseHeaders } = callback.mock.calls[0][0];
    expect(responseHeaders['content-security-policy']).toBeUndefined();
    expect(responseHeaders['Content-Security-Policy']).toEqual([
      buildContentSecurityPolicy({ isDev: false }),
    ]);
    expect(responseHeaders['X-Test']).toEqual(['ok']);
  });

  it('safely no-ops when session or webRequest is undefined', () => {
    expect(() => installCspHeaderHandler(undefined, { isDev: false })).not.toThrow();
    expect(() => installCspHeaderHandler({} as any, { isDev: false })).not.toThrow();
  });
});
