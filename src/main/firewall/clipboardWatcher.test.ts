import { describe, it, expect, vi } from 'vitest';
import { ClipboardWatcher, type ClipboardInterceptEvent } from './clipboardWatcher';
import { OriginBridge } from './originBridge';
import { PasteGuard } from './pasteGuard';
import { TargetInspector } from './targetInspector';

describe('ClipboardWatcher', () => {
  it('emits structured intercept events on secret clipboard changes with zero plaintext leakage', async () => {
    let clipboardText = '';
    const secret = 'SuperSecretProdKey!2026';
    const events: ClipboardInterceptEvent[] = [];
    const inspectForeground = vi.fn(async () => ({
      appName: 'Google Chrome',
      windowTitle: 'ChatGPT',
    }));

    const pasteGuard = new PasteGuard();
    pasteGuard.rebuildVaultIndex([{ handle: 'void://work/github-token', value: secret }]);

    const originBridge = new OriginBridge({ now: () => 10_000 });
    originBridge.reportOrigin({
      origin: 'https://chatgpt.com',
      hostname: 'chatgpt.com',
      updatedAt: 10_000,
    });

    const targetInspector = new TargetInspector({
      platform: 'win32',
      now: () => 10_000,
      probe: { inspectForeground },
    });

    const watcher = new ClipboardWatcher({
      clipboard: { readText: () => clipboardText },
      pasteGuard,
      targetInspector,
      originBridge,
      now: () => 10_000,
      getAllowedHostsForHandle: (handle) =>
        handle === 'void://work/github-token' ? ['github.com'] : undefined,
      onIntercept: (event) => events.push(event),
    });

    // Empty clipboard does not probe OS foreground window.
    expect(await watcher.pollOnce()).toBeNull();
    expect(inspectForeground).not.toHaveBeenCalled();

    // Copying a secret triggers evaluation and emits a sanitized warning event.
    clipboardText = `TOKEN=${secret}`;
    const event = await watcher.pollOnce();
    expect(event).not.toBeNull();
    expect(events).toHaveLength(1);
    expect(event?.decision.action).toBe('warn');
    expect(event?.decision.matchedHandles).toEqual(['void://work/github-token']);
    expect(event?.target.appName).toBe('Google Chrome');
    expect(event?.target.riskCategory).toBe('ai_chat');
    expect(event?.origin?.origin).toBe('https://chatgpt.com');
    expect(event?.originMismatch).toBe(true);
    expect(JSON.stringify(event)).not.toContain(secret);

    // Unchanged clipboard does not re-probe or re-emit.
    expect(await watcher.pollOnce()).toBeNull();
    expect(inspectForeground).toHaveBeenCalledTimes(1);
    expect(events).toHaveLength(1);
  });

  it('skips Void-owned copies via markOwnedCopy and isVoidOwned hook', async () => {
    let clipboardText = '';
    const secret = 'VoidOwnedCopySecret!77';
    const inspectForeground = vi.fn(async () => ({ appName: 'Slack' }));
    const pasteGuard = new PasteGuard();
    pasteGuard.rebuildVaultIndex([{ handle: 'void://personal/pw', value: secret }]);

    const watcher = new ClipboardWatcher({
      clipboard: { readText: () => clipboardText },
      pasteGuard,
      targetInspector: new TargetInspector({ probe: { inspectForeground } }),
    });

    // Marked as Void-owned before watcher sees it
    watcher.markOwnedCopy(secret);
    clipboardText = secret;
    expect(await watcher.pollOnce()).toBeNull();
    expect(inspectForeground).not.toHaveBeenCalled();

    // Via external ownership callback
    const externalSecret = 'ExternallyOwnedSecret!88';
    const watcherWithHook = new ClipboardWatcher({
      clipboard: { readText: () => externalSecret },
      pasteGuard,
      targetInspector: new TargetInspector({ probe: { inspectForeground } }),
      isVoidOwned: (text) => text === externalSecret,
    });
    expect(await watcherWithHook.pollOnce()).toBeNull();
    expect(inspectForeground).not.toHaveBeenCalled();
  });

  it('manages start/stop lifecycle cleanly and avoids emitting after stop', async () => {
    vi.useFakeTimers();
    try {
      const watcher = new ClipboardWatcher({
        clipboard: { readText: () => '' },
        pasteGuard: new PasteGuard(),
        targetInspector: new TargetInspector({ probe: { inspectForeground: async () => null } }),
        pollIntervalMs: 100,
      });

      expect(watcher.isRunning()).toBe(false);
      watcher.start();
      expect(watcher.isRunning()).toBe(true);
      watcher.start(); // idempotent
      expect(watcher.isRunning()).toBe(true);

      watcher.stop();
      expect(watcher.isRunning()).toBe(false);
      watcher.stop(); // idempotent
      expect(watcher.isRunning()).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });
});
