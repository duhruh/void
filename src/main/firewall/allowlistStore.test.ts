import * as fsPromises from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  FIREWALL_ALLOWLIST_FILENAME,
  FirewallAllowlistStore,
} from './allowlistStore';

describe('FirewallAllowlistStore', () => {
  let tmpDir: string;
  let filePath: string;

  beforeEach(async () => {
    tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'void-fw-allowlist-'));
    filePath = path.join(tmpDir, FIREWALL_ALLOWLIST_FILENAME);
  });

  afterEach(async () => {
    await fsPromises.rm(tmpDir, { recursive: true, force: true });
  });

  it('persists rules atomically across instances with zero leftover .tmp files', async () => {
    const store = new FirewallAllowlistStore({ filePath });
    const rule = await store.add({
      handle: 'void://work/openai-key',
      targetApp: '  Google Chrome  ',
      targetOrigin: 'https://ChatGPT.com/c/123?token=should-strip#frag',
    });

    expect(rule.id).toBeTruthy();
    expect(rule.handle).toBe('void://work/openai-key');
    expect(rule.targetApp).toBe('google chrome');
    expect(rule.targetOrigin).toBe('https://chatgpt.com');
    expect(rule.createdAt).toBeTruthy();

    const files = await fsPromises.readdir(tmpDir);
    expect(files).toEqual([FIREWALL_ALLOWLIST_FILENAME]);

    const raw = await fsPromises.readFile(filePath, 'utf8');
    expect(raw).not.toContain('should-strip');
    expect(raw).not.toContain('#frag');

    const reloaded = new FirewallAllowlistStore({ filePath });
    const listed = await reloaded.list();
    expect(listed).toEqual([rule]);
  });

  it('deduplicates identical rules and supports remove and clear', async () => {
    const store = new FirewallAllowlistStore({ filePath });
    const first = await store.add({
      handle: 'void://personal/github',
      targetApp: 'Slack',
    });
    const duplicate = await store.add({
      handle: 'void://personal/github',
      targetApp: 'slack',
    });
    expect(duplicate.id).toBe(first.id);
    expect(await store.list()).toHaveLength(1);

    const second = await store.add({
      targetApp: 'Terminal',
      targetOrigin: 'https://api.example.com',
    });
    expect(await store.list()).toHaveLength(2);

    expect(await store.remove('non-existent')).toBe(false);
    expect(await store.remove(first.id)).toBe(true);
    expect((await store.list()).map((r) => r.id)).toEqual([second.id]);

    expect(await store.clear()).toBe(1);
    expect(await store.list()).toEqual([]);
  });

  it('rejects non-opaque handles and empty targetApp so raw secrets cannot be stored', async () => {
    const store = new FirewallAllowlistStore({ filePath });
    await expect(
      store.add({
        handle: 'sk-live-raw-secret-value',
        targetApp: 'Chrome',
      })
    ).rejects.toThrow(/void:\/\//);

    await expect(
      store.add({
        handle: 'void://work/key with spaces',
        targetApp: 'Chrome',
      })
    ).rejects.toThrow(/void:\/\//);

    await expect(
      store.add({
        targetApp: '   ',
      })
    ).rejects.toThrow(/targetApp/);

    expect(await store.list()).toEqual([]);
  });

  it('matches per-handle, per-origin, and destination-wide rules accurately', async () => {
    const store = new FirewallAllowlistStore({ filePath });
    await store.add({
      handle: 'void://work/openai',
      targetApp: 'Chrome',
      targetOrigin: 'https://chatgpt.com',
    });
    await store.add({
      targetApp: '1Password',
    });

    // Exact handle + app + origin matches
    expect(
      await store.isAllowlisted('void://work/openai', 'chrome', 'https://chatgpt.com/chat')
    ).toBe(true);

    // Different handle does not match
    expect(
      await store.isAllowlisted('void://work/stripe', 'chrome', 'https://chatgpt.com')
    ).toBe(false);

    // Different origin in same app does not match
    expect(
      await store.isAllowlisted('void://work/openai', 'chrome', 'https://evil.example.com')
    ).toBe(false);

    // Missing origin does not match origin-scoped rule
    expect(await store.isAllowlisted('void://work/openai', 'chrome')).toBe(false);

    // Destination-wide rule (no handle, no origin) matches any handle/origin in that app
    expect(await store.isAllowlisted('void://anything/here', '1password')).toBe(true);
    expect(
      await store.isAllowlisted(undefined, '1Password', 'https://vault.example.com')
    ).toBe(true);
  });

  it('recovers gracefully from malformed JSON on disk', async () => {
    await fsPromises.writeFile(filePath, '{corrupted json', 'utf8');
    const store = new FirewallAllowlistStore({ filePath });
    expect(await store.list()).toEqual([]);
  });
});
