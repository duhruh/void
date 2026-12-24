import { describe, it, expect } from 'vitest';
import {
  TargetInspector,
  classifyDestinationRisk,
  isWaylandEnvironment,
} from './targetInspector';

describe('classifyDestinationRisk', () => {
  it('classifies AI chat, messaging, issue tracker, browser, terminal/IDE, and unknown', () => {
    expect(classifyDestinationRisk({ appName: 'Google Chrome', windowTitle: 'ChatGPT - New chat' })).toBe('ai_chat');
    expect(classifyDestinationRisk({ appName: 'Google Chrome' }, 'claude.ai')).toBe('ai_chat');
    expect(classifyDestinationRisk({ appName: 'Slack', bundleId: 'com.tinyspeck.slackmacgap' })).toBe('messaging');
    expect(classifyDestinationRisk({ appName: 'Discord' })).toBe('messaging');
    expect(classifyDestinationRisk({ appName: 'Firefox', windowTitle: 'Linear - Issues' })).toBe('issue_tracker');
    expect(classifyDestinationRisk({ appName: 'Firefox' }, 'github.com')).toBe('issue_tracker');
    expect(classifyDestinationRisk({ appName: 'Google Chrome', windowTitle: 'Docs Home' })).toBe('browser');
    expect(classifyDestinationRisk({ appName: 'Code', processName: 'Code.exe', windowTitle: 'void - Visual Studio Code' })).toBe('terminal_ide');
    expect(classifyDestinationRisk({ appName: 'wt.exe', processName: 'WindowsTerminal' })).toBe('terminal_ide');
    expect(classifyDestinationRisk({ appName: 'Calculator' })).toBe('unknown');
  });

  it('prefers higher-risk origin classification over generic browser app name', () => {
    expect(classifyDestinationRisk({ appName: 'Safari', windowTitle: 'Tab' }, 'chatgpt.com')).toBe('ai_chat');
    expect(classifyDestinationRisk({ appName: 'Brave Browser', windowTitle: 'Tab' }, 'app.slack.com')).toBe('messaging');
  });
});

describe('TargetInspector', () => {
  it('inspects Windows foreground window metadata via injectable probe', async () => {
    const inspector = new TargetInspector({
      platform: 'win32',
      now: () => 1700000000000,
      isBrowserExtensionConnected: () => true,
      probe: {
        inspectForeground: async () => ({
          appName: 'msedge',
          processName: 'msedge',
          windowTitle: 'Perplexity - Microsoft Edge',
          pid: 4242,
        }),
      },
    });

    const dest = await inspector.getActiveDestination();
    expect(dest).toEqual({
      appName: 'msedge',
      processName: 'msedge',
      windowTitle: 'Perplexity - Microsoft Edge',
      pid: 4242,
      riskCategory: 'ai_chat',
      source: 'os-probe',
      observedAt: 1700000000000,
    });

    const status = await inspector.getPermissionStatus();
    expect(status.platform).toBe('win32');
    expect(status.foregroundInspection).toBe('granted');
    expect(status.clipboardMonitoring).toBe('granted');
    expect(status.waylandSession).toBe(false);
    expect(status.browserExtensionConnected).toBe(true);
  });

  it('reports macOS Accessibility and Input Monitoring permission guidance cleanly', async () => {
    const deniedInspector = new TargetInspector({
      platform: 'darwin',
      probe: {
        inspectForeground: async () => null,
        getPermissionStatus: async () => ({
          accessibilityGranted: false,
          inputMonitoringGranted: false,
        }),
      },
    });

    const dest = await deniedInspector.getActiveDestination();
    expect(dest.appName).toBe('unknown');
    expect(dest.source).toBe('fallback');
    expect(dest.riskCategory).toBe('unknown');

    const deniedStatus = await deniedInspector.getPermissionStatus();
    expect(deniedStatus.platform).toBe('darwin');
    expect(deniedStatus.foregroundInspection).toBe('denied');
    expect(deniedStatus.accessibilityGranted).toBe(false);
    expect(deniedStatus.inputMonitoringGranted).toBe(false);
    expect(deniedStatus.guidance).toContain('Accessibility');

    const partialInspector = new TargetInspector({
      platform: 'darwin',
      probe: {
        getPermissionStatus: async () => ({
          accessibilityGranted: true,
          inputMonitoringGranted: false,
        }),
      },
    });

    const partialStatus = await partialInspector.getPermissionStatus();
    expect(partialStatus.foregroundInspection).toBe('granted');
    expect(partialStatus.guidance).toContain('Input Monitoring');
  });

  it('degrades gracefully on Linux Wayland sessions and supports X11 probes', async () => {
    expect(isWaylandEnvironment({ XDG_SESSION_TYPE: 'wayland' })).toBe(true);
    expect(isWaylandEnvironment({ WAYLAND_DISPLAY: 'wayland-0' })).toBe(true);
    expect(isWaylandEnvironment({ XDG_SESSION_TYPE: 'x11' })).toBe(false);

    const waylandInspector = new TargetInspector({
      platform: 'linux',
      env: { XDG_SESSION_TYPE: 'wayland', WAYLAND_DISPLAY: 'wayland-0' },
      isBrowserExtensionConnected: () => false,
      probe: {
        inspectForeground: async () => null,
      },
    });

    const status = await waylandInspector.getPermissionStatus();
    expect(status.platform).toBe('linux');
    expect(status.waylandSession).toBe(true);
    expect(status.foregroundInspection).toBe('limited');
    expect(status.clipboardMonitoring).toBe('limited');
    expect(status.browserExtensionConnected).toBe(false);
    expect(status.guidance).toContain('Wayland');

    const x11Inspector = new TargetInspector({
      platform: 'linux',
      env: { XDG_SESSION_TYPE: 'x11' },
      probe: {
        inspectForeground: async () => ({
          appName: 'gnome-terminal',
          windowTitle: 'dev@box:~/repos/void',
          pid: 1337,
        }),
      },
    });

    const x11Dest = await x11Inspector.getActiveDestination();
    expect(x11Dest.riskCategory).toBe('terminal_ide');
    expect(x11Dest.source).toBe('os-probe');

    const x11Status = await x11Inspector.getPermissionStatus();
    expect(x11Status.waylandSession).toBe(false);
    expect(x11Status.foregroundInspection).toBe('granted');
  });

  it('handles probe errors by returning safe fallback metadata', async () => {
    const inspector = new TargetInspector({
      platform: 'darwin',
      probe: {
        inspectForeground: async () => {
          throw new Error('probe exploded');
        },
      },
    });

    const dest = await inspector.getActiveDestination({ hostname: 'chatgpt.com' });
    expect(dest.source).toBe('fallback');
    expect(dest.appName).toBe('unknown');
    expect(dest.riskCategory).toBe('ai_chat');
  });
});
