import { describe, it, expect } from 'vitest';
import {
  ContextAwareness,
  detectRepoFromPath,
  detectRepoFromTitle,
} from './contextAwareness';
import { OriginBridge } from './originBridge';
import { TargetInspector } from './targetInspector';

describe('repo detection helpers', () => {
  it('detects git, jj, and colocated repos from POSIX and Windows paths', () => {
    const existing = new Set([
      '/home/alice/repos/void/.git',
      '/home/alice/repos/void/.jj',
      '/home/alice/repos/jj-only/.jj',
      'C:\\work\\acme-api\\.git',
    ]);
    const existsSync = (p: string) => existing.has(p);

    expect(
      detectRepoFromPath('/home/alice/repos/void/src/main', 'cwd', { existsSync })
    ).toEqual({
      name: 'void',
      rootPath: '/home/alice/repos/void',
      vcs: 'both',
      source: 'cwd',
    });

    expect(
      detectRepoFromPath('~/repos/jj-only/lib', 'cwd', {
        existsSync,
        homeDir: '/home/alice',
      })
    ).toEqual({
      name: 'jj-only',
      rootPath: '/home/alice/repos/jj-only',
      vcs: 'jj',
      source: 'cwd',
    });

    expect(
      detectRepoFromTitle('server.ts — C:\\work\\acme-api\\src\\server.ts — Visual Studio Code', {
        existsSync,
      })
    ).toEqual({
      name: 'acme-api',
      rootPath: 'C:\\work\\acme-api',
      vcs: 'git',
      source: 'window-title',
    });

    expect(detectRepoFromTitle('Untitled - Notepad', { existsSync })).toBeNull();
  });
});

describe('ContextAwareness', () => {
  it('combines active app, fresh browser origin, and detected local repo on-device', async () => {
    const existing = new Set(['/Users/dev/code/void/.jj', '/Users/dev/code/void/.git']);
    const now = 50_000;

    const originBridge = new OriginBridge({ now: () => now });
    originBridge.reportOrigin({
      origin: 'https://github.com',
      hostname: 'github.com',
      updatedAt: now,
    });

    const targetInspector = new TargetInspector({
      platform: 'darwin',
      now: () => now,
      probe: {
        inspectForeground: async () => ({
          appName: 'Visual Studio Code',
          windowTitle: 'pasteGuard.ts - /Users/dev/code/void/src/main - Visual Studio Code',
        }),
      },
    });

    const contextAwareness = new ContextAwareness({
      targetInspector,
      originBridge,
      existsSync: (p) => existing.has(p),
      now: () => now,
    });

    const snapshot = await contextAwareness.getSnapshot();
    expect(snapshot.capturedAt).toBe(now);
    expect(snapshot.app.appName).toBe('Visual Studio Code');
    expect(snapshot.origin?.hostname).toBe('github.com');
    expect(snapshot.repo).toEqual({
      name: 'void',
      rootPath: '/Users/dev/code/void',
      vcs: 'both',
      source: 'window-title',
    });
  });
});
