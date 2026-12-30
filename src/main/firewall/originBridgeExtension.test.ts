import * as fs from 'fs';
import * as path from 'path';
import { describe, expect, it } from 'vitest';

const extDir = path.resolve(__dirname, '../../../extensions/void-origin-bridge');

describe('Void Origin Bridge extension package', () => {
  it('declares popup action and minimal privacy-preserving permissions in manifest.json', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.version).toBe('1.1.1');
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
