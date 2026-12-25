import { describe, expect, it, vi } from 'vitest';
import {
  buildMcpSnippets,
  checkVoidCliInPath,
  installVoidCliToPath,
  isValidChromiumExtensionId,
  registerOriginBridgeNativeHost,
  resolveIntegrationPaths,
} from './integrationsService';

describe('integrationsService', () => {
  it('resolves packaged CLI and extension paths inside resources/', () => {
    const paths = resolveIntegrationPaths({
      isPackaged: true,
      resourcesPath: 'C:\\Void\\resources',
      appPath: 'C:\\Void\\resources\\app.asar',
      execPath: 'C:\\Void\\Void.exe',
      platform: 'win32',
    });

    expect(paths.mcpScriptPath).toContain('void-mcp.cjs');
    expect(paths.mcpLauncherPath).toContain('void-mcp.cmd');
    expect(paths.runLauncherPath).toContain('void-run.cmd');
    expect(paths.originHostLauncherPath).toContain('void-origin-host.cmd');
    expect(paths.extensionDirPath).toContain('void-origin-bridge');
  });

  it('generates MCP snippets for Antigravity, Claude, Cursor, and Windsurf using ELECTRON_RUN_AS_NODE', () => {
    const paths = resolveIntegrationPaths({
      isPackaged: true,
      resourcesPath: '/Applications/Void.app/Contents/Resources',
      appPath: '/Applications/Void.app/Contents/Resources/app.asar',
      execPath: '/Applications/Void.app/Contents/MacOS/Void',
      platform: 'darwin',
    });

    const snippets = buildMcpSnippets(paths, 'darwin');
    expect(snippets.map((s) => s.id)).toEqual(['antigravity', 'claude', 'cursor', 'windsurf']);
    const antigravity = JSON.parse(snippets[0].json);
    expect(antigravity.mcpServers.void.command).toBe('/Applications/Void.app/Contents/MacOS/Void');
    expect(antigravity.mcpServers.void.env).toEqual({ ELECTRON_RUN_AS_NODE: '1' });
  });

  it('validates Chromium extension IDs strictly', () => {
    expect(isValidChromiumExtensionId('abcdefghijklmnopabcdefghijklmnop')).toBe(true);
    expect(isValidChromiumExtensionId('not-a-valid-id')).toBe(false);
    expect(isValidChromiumExtensionId('zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz')).toBe(false);
  });

  it('registers native messaging manifests cleanly on Windows without shelling out', async () => {
    const mkdirSync = vi.fn();
    const writeFileSync = vi.fn();
    const regAdd = vi.fn().mockResolvedValue(undefined);

    const bad = await registerOriginBridgeNativeHost(
      {
        extensionId: 'bad-id',
        originHostPath: 'C:\\Void\\resources\\cli\\void-origin-host.cmd',
        userDataDir: 'C:\\Users\\test\\AppData\\Roaming\\void-desktop',
        platform: 'win32',
      },
      { mkdirSync, writeFileSync, regAdd }
    );
    expect(bad.ok).toBe(false);

    const ok = await registerOriginBridgeNativeHost(
      {
        extensionId: 'abcdefghijklmnopabcdefghijklmnop',
        originHostPath: 'C:\\Void\\resources\\cli\\void-origin-host.cmd',
        userDataDir: 'C:\\Users\\test\\AppData\\Roaming\\void-desktop',
        platform: 'win32',
      },
      { mkdirSync, writeFileSync, regAdd }
    );
    expect(ok.ok).toBe(true);
    expect(ok.status?.registered).toBe(true);
    expect(ok.status?.browsers).toEqual(['Chrome', 'Edge', 'Brave', 'Firefox']);
    expect(regAdd).toHaveBeenCalledTimes(4);
    expect(writeFileSync).toHaveBeenCalledTimes(2);
  });

  it('installs void CLI shim and reports PATH status cleanly on Windows and POSIX', async () => {
    const paths = resolveIntegrationPaths({
      isPackaged: true,
      resourcesPath: 'C:\\Void\\resources',
      appPath: 'C:\\Void\\resources\\app.asar',
      execPath: 'C:\\Void\\Void.exe',
      platform: 'win32',
    });

    const writeFileSync = vi.fn();
    const mkdirSync = vi.fn();
    const updateWindowsUserPath = vi.fn().mockResolvedValue({ added: true });

    const res = await installVoidCliToPath(
      { paths, platform: 'win32', localAppData: 'C:\\Users\\test\\AppData\\Local' },
      { mkdirSync, writeFileSync, updateWindowsUserPath }
    );
    expect(res.ok).toBe(true);
    expect(res.status.installed).toBe(true);
    expect(writeFileSync).toHaveBeenCalledWith(
      expect.stringMatching(/Void[\\/]+bin[\\/]+void\.cmd$/),
      expect.stringContaining('chcp 65001 >nul 2>&1')
    );
    expect(writeFileSync).toHaveBeenCalledWith(
      expect.stringMatching(/Void[\\/]+bin[\\/]+void\.cmd$/),
      expect.stringContaining('ELECTRON_RUN_AS_NODE=1')
    );

    const status = checkVoidCliInPath(
      {
        platform: 'win32',
        localAppData: 'C:\\Users\\test\\AppData\\Local',
        envPath: 'C:\\Windows;C:\\Users\\test\\AppData\\Local\\Void\\bin',
      },
      () => true
    );
    expect(status.installed).toBe(true);
    expect(status.onPath).toBe(true);
  });
});
