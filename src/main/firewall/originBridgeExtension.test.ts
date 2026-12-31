import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createRequire } from 'module';
import { describe, expect, it } from 'vitest';

const require = createRequire(import.meta.url);
const {
  EXTENSION_MANIFEST_REL,
  isValidManifestVersion,
  toManifestVersion,
  syncExtensionManifestVersion,
} = require('../../../scripts/sync-extension-version.js') as {
  EXTENSION_MANIFEST_REL: string;
  isValidManifestVersion: (value: unknown) => boolean;
  toManifestVersion: (semverVersion: string) => string;
  syncExtensionManifestVersion: (opts?: { rootDir?: string; version?: string }) => {
    changed: boolean;
    previousVersion: string;
    version: string;
    manifestPath: string;
  };
};

const repoRoot = path.resolve(__dirname, '../../..');
const extDir = path.join(repoRoot, 'extensions/void-origin-bridge');

describe('Void Origin Bridge extension package', () => {
  it('declares popup action and minimal privacy-preserving permissions in manifest.json', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
    const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
    expect(manifest.manifest_version).toBe(3);
    expect(isValidManifestVersion(manifest.version)).toBe(true);
    expect(manifest.version).toBe(toManifestVersion(pkg.version));
    expect(manifest.permissions).toEqual(['nativeMessaging', 'tabs']);
    expect(manifest.action?.default_popup).toBe('popup.html');
    expect(manifest.action?.default_title).toBe('Void Origin Bridge');
    expect(manifest.action?.default_icon?.['32']).toBe('icons/icon-32.png');
    expect(manifest.content_scripts).toBeUndefined();
  });

  it('ships popup.html, popup.js, and message-aware background.js', () => {
    const popupHtml = fs.readFileSync(path.join(extDir, 'popup.html'), 'utf8');
    const popupJs = fs.readFileSync(path.join(extDir, 'popup.js'), 'utf8');
    const backgroundJs = fs.readFileSync(path.join(extDir, 'background.js'), 'utf8');

    expect(popupHtml).toContain('Void Origin Bridge');
    expect(popupHtml).toContain('popup.js');
    expect(popupHtml).toContain('copy-id-btn');
    expect(popupJs).toContain('get-status');
    expect(popupJs).toContain('ping-now');
    expect(popupJs).toMatch(/DOMContentLoaded[\s\S]*ping-now/);
    expect(backgroundJs).toContain('onMessage');
    expect(backgroundJs).toContain('setBadgeText');
    expect(backgroundJs).toContain('#10B981');
    expect(backgroundJs).toContain('{ ping: true }');
  });

  it('uses a flush Void-aligned popup shell with auto light/dark theme and zero external URLs', () => {
    const popupHtml = fs.readFileSync(path.join(extDir, 'popup.html'), 'utf8');
    const popupJs = fs.readFileSync(path.join(extDir, 'popup.js'), 'utf8');

    expect(popupHtml).toContain('padding: 0;');
    expect(popupHtml).toContain('border-radius: 12px');
    expect(popupHtml).toContain('border-radius: 999px');
    expect(popupHtml).toContain('prefers-color-scheme: light');
    for (const id of [
      'popup-shell',
      'status-badge',
      'origin-value',
      'sync-value',
      'refresh-btn',
      'copy-id-btn',
      'ext-id',
      'error-hint',
    ]) {
      expect(popupHtml).toContain(`id="${id}"`);
    }
    expect(popupHtml).not.toMatch(/https?:\/\//i);
    expect(popupJs).toContain('dataset.state');
  });
});

describe('sync-extension-version script', () => {
  it('converts valid semver versions to MV3 numeric manifest versions and rejects invalid inputs', () => {
    expect(toManifestVersion('3.5.4')).toBe('3.5.4');
    expect(toManifestVersion('3.6.0-rc.1+abc')).toBe('3.6.0');
    expect(() => toManifestVersion('v3.5.4')).toThrow();
    expect(() => toManifestVersion('1.70000.0')).toThrow();
    expect(() => toManifestVersion('01.2.3')).toThrow();
    expect(() => toManifestVersion('')).toThrow();
  });

  it('updates only manifest.version, preserves formatting and trailing LF, and is idempotent', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'void-ext-sync-'));
    try {
      const manifestPath = path.join(tmpRoot, EXTENSION_MANIFEST_REL);
      fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
      const initial = {
        manifest_version: 3,
        name: 'Void Origin Bridge',
        version: '1.1.1',
        permissions: ['nativeMessaging', 'tabs'],
      };
      fs.writeFileSync(path.join(tmpRoot, 'package.json'), JSON.stringify({ version: '3.5.4' }, null, 2) + '\n', 'utf8');
      fs.writeFileSync(manifestPath, JSON.stringify(initial, null, 2) + '\n', 'utf8');

      const first = syncExtensionManifestVersion({ rootDir: tmpRoot });
      expect(first).toEqual({
        changed: true,
        previousVersion: '1.1.1',
        version: '3.5.4',
        manifestPath,
      });

      const updatedRaw = fs.readFileSync(manifestPath, 'utf8');
      expect(updatedRaw.endsWith('\n')).toBe(true);
      expect(updatedRaw).not.toContain('\r\n');
      expect(JSON.parse(updatedRaw)).toEqual({
        ...initial,
        version: '3.5.4',
      });

      const second = syncExtensionManifestVersion({ rootDir: tmpRoot });
      expect(second).toEqual({
        changed: false,
        previousVersion: '3.5.4',
        version: '3.5.4',
        manifestPath,
      });
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
