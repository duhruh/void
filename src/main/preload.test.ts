import { describe, it, expect, vi, beforeEach } from 'vitest';
import { contextBridge, ipcRenderer, webUtils } from 'electron';

// Mock electron
vi.mock('electron', () => {
  return {
    contextBridge: {
      exposeInMainWorld: vi.fn(),
    },
    ipcRenderer: {
      invoke: vi.fn(),
      on: vi.fn(),
      removeListener: vi.fn(),
    },
    webUtils: {
      getPathForFile: vi.fn(),
    },
  };
});

describe('Preload Bridge', () => {
  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
  });

  it('should expose API to main world', async () => {
    // Import preload to trigger the code execution
    await import('./preload');

    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('gopass', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('config', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('windowControl', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('gpg', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('fileTokens', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('pinentry', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('gatekeeper', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('security', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('voidDrop', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('vault', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('audit', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('broker', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('ai', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('firewall', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('workflows', expect.any(Object));
    expect(contextBridge.exposeInMainWorld).toHaveBeenCalledWith('totp', expect.any(Object));
  });

  it('should route window.totp methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const totpExposed = mockCalls.find(call => call[0] === 'totp')?.[1] as any;
    expect(totpExposed).toBeDefined();

    await totpExposed.parse('JBSWY3DPEHPK3PXP');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:parse', 'JBSWY3DPEHPK3PXP', undefined);

    await totpExposed.generate('otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:generate', 'otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP');

    await totpExposed.generateQr('otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:generate-qr', 'otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP');

    await totpExposed.decodeMigration('otpauth-migration://offline?data=abc');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:decode-migration', 'otpauth-migration://offline?data=abc');

    await totpExposed.encodeMigration(['otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP']);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:encode-migration', ['otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP']);

    await totpExposed.copyCodeForSecret('work/github');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:copy-for-secret', 'work/github');

    await totpExposed.copyCodeForSecret('work/github', 'vault-1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:copy-for-secret', 'work/github', 'vault-1');

    await totpExposed.previewCodeForSecret('work/github');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:preview-for-secret', 'work/github');

    await totpExposed.previewCodeForSecret('work/github', 'vault-1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:preview-for-secret', 'work/github', 'vault-1');

    await totpExposed.decodeQrImage('ZmFrZQ==');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:decode-qr-image', 'ZmFrZQ==');

    const rgba = new Uint8Array([255, 255, 255, 255]);
    await totpExposed.decodeQrRgba(rgba, 1, 1);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('totp:decode-qr-rgba', { data: rgba, width: 1, height: 1 });
  });

  it('should route expanded window.vault methods (including copyField) to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const vaultExposed = mockCalls.find(call => call[0] === 'vault')?.[1] as any;
    expect(vaultExposed).toBeDefined();

    await vaultExposed.copyField('work/email', 'password');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:copy-field', 'work/email', 'password');

    await vaultExposed.listVaults();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:list-vaults');

    await vaultExposed.listEntries();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:list');

    await vaultExposed.listEntries('work');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:list', 'work');

    await vaultExposed.getEntry('work', 'e1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:get', 'work', 'e1');

    await vaultExposed.cancelPendingGet();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:cancel-pending-get');

    const mockEntry = { id: 'e1', path: 'a/b' };
    await vaultExposed.putEntry('work', mockEntry);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:put', 'work', mockEntry);

    await vaultExposed.deleteEntry('work', 'e1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:delete', 'work', 'e1');

    await vaultExposed.moveEntry('work', 'e1', 'folder/e1', true);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:move', 'work', 'e1', 'folder/e1', true);

    const vaultMoves = [{ from: 'e1', to: 'folder/e1' }];
    await vaultExposed.moveEntries('work', vaultMoves, false);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:move-batch', 'work', vaultMoves, false);

    await vaultExposed.sync();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:sync');

    await vaultExposed.sync('work');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:sync', 'work');

    await vaultExposed.getRecipients('work');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:recipients', 'work');

    await vaultExposed.pwgen('24');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:pwgen', '24');
  });

  it('should emit one-time-per-method deprecation warnings for legacy gopass and gpg bridges', async () => {
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      await import('./preload');

      const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
      const gopassExposed = mockCalls.find(call => call[0] === 'gopass')?.[1] as any;
      const gpgExposed = mockCalls.find(call => call[0] === 'gpg')?.[1] as any;

      await gopassExposed.listSecrets();
      await gopassExposed.listSecrets();
      expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:list');
      const listSecretsWarns = warnSpy.mock.calls.filter(([msg]) =>
        String(msg).includes('window.gopass.listSecrets')
      );
      expect(listSecretsWarns).toHaveLength(1);
      expect(String(listSecretsWarns[0][0])).toContain('migrate to window.vault.*');

      await gopassExposed.listMounts();
      const mountWarns = warnSpy.mock.calls.filter(([msg]) =>
        String(msg).includes('window.gopass.listMounts')
      );
      expect(mountWarns).toHaveLength(1);
      expect(String(mountWarns[0][0])).toContain('window.vault.listVaults() / multi-vault management');
      expect(String(mountWarns[0][0])).not.toContain('migrate to window.vault.*');

      await gopassExposed.getUpdateStatus();
      const updateWarns = warnSpy.mock.calls.filter(([msg]) =>
        String(msg).includes('window.gopass.getUpdateStatus')
      );
      expect(updateWarns).toHaveLength(1);
      expect(String(updateWarns[0][0])).toContain('legacy namespace; will move to a dedicated updater API');
      expect(String(updateWarns[0][0])).not.toContain('migrate to window.vault.*');

      await gopassExposed.readBinarySecret('bin/a');
      const binaryWarns = warnSpy.mock.calls.filter(([msg]) =>
        String(msg).includes('window.gopass.readBinarySecret')
      );
      expect(binaryWarns).toHaveLength(1);
      expect(String(binaryWarns[0][0])).toContain('legacy gopass binary API; will move to window.vault streaming API');
      expect(String(binaryWarns[0][0])).not.toContain('migrate to window.vault.*');

      await gpgExposed.check();
      await gpgExposed.check();
      expect(ipcRenderer.invoke).toHaveBeenCalledWith('gpg:check');
      const gpgWarns = warnSpy.mock.calls.filter(([msg]) =>
        String(msg).includes('window.gpg.check')
      );
      expect(gpgWarns).toHaveLength(1);
      expect(String(gpgWarns[0][0])).toContain('migrate to OpenPgpCryptoProvider / OpenPgpSigningProvider via main process');
      expect(String(gpgWarns[0][0])).not.toContain('migrate to window.vault.*');
    } finally {
      warnSpy.mockRestore();
    }
  });

  it('should route gopass methods to ipcRenderer.invoke', async () => {
    await import('./preload');
    
    // Retrieve the exposed gopass object from mock calls
    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const gopassExposed = mockCalls.find(call => call[0] === 'gopass')?.[1] as any;

    expect(gopassExposed).toBeDefined();

    // Test listSecrets
    vi.mocked(ipcRenderer.invoke).mockResolvedValueOnce(['pwd1']);
    const list = await gopassExposed.listSecrets();
    expect(list).toEqual(['pwd1']);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:list');

    // Test showSecret
    vi.mocked(ipcRenderer.invoke).mockResolvedValueOnce({ password: '123' });
    const secret = await gopassExposed.showSecret('my/path');
    expect(secret).toEqual({ password: '123' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:show', 'my/path');

    // Test insertSecret
    await gopassExposed.insertSecret('my/path', 'pwd', { u: 'admin' }, 'body');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:insert', 'my/path', 'pwd', { u: 'admin' }, 'body');

    // Test quickCreateSecret
    await gopassExposed.quickCreateSecret('websites/example.com/u', 'pwd', { username: 'u' }, '');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:quick-create', 'websites/example.com/u', 'pwd', { username: 'u' }, '');

    // Test onSecretsChanged
    const unsubSecrets = gopassExposed.onSecretsChanged(vi.fn());
    expect(ipcRenderer.on).toHaveBeenCalledWith('gopass:secrets-changed', expect.any(Function));
    unsubSecrets();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('gopass:secrets-changed', expect.any(Function));

    // Test deleteSecret
    await gopassExposed.deleteSecret('my/path');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:delete', 'my/path');

    // Test moveSecret
    await gopassExposed.moveSecret('old/path', 'new/path', true);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:move', 'old/path', 'new/path', true);

    // Test moveSecrets
    const gopassMoves = [{ from: 'a/1', to: 'b/1' }];
    await gopassExposed.moveSecrets(gopassMoves, false);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:move-batch', gopassMoves, false);

    // Test mergeSecrets
    const mergePayload = {
      destinationPath: 'websites/github.com/alice',
      sourcePath: 'totp/github/alice',
      password: 'pwd',
      metadata: { username: 'alice' },
      rawBody: '',
      totpUri: 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
      deleteSource: true,
    };
    vi.mocked(ipcRenderer.invoke).mockResolvedValueOnce({
      destinationPath: 'websites/github.com/alice',
      sourcePath: 'totp/github/alice',
      deletedSource: true,
    });
    const mergeResult = await gopassExposed.mergeSecrets(mergePayload);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:merge', mergePayload);
    expect(mergeResult.deletedSource).toBe(true);

    // Test syncSecrets
    await gopassExposed.syncSecrets();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:sync');
  });

  it('should route config methods to ipcRenderer.invoke', async () => {
    await import('./preload');
    
    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const configExposed = mockCalls.find(call => call[0] === 'config')?.[1] as any;

    expect(configExposed).toBeDefined();

    vi.mocked(ipcRenderer.invoke).mockResolvedValueOnce({ version: '1.0' });
    const loaded = await configExposed.loadConfig();
    expect(loaded).toEqual({ version: '1.0' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('config:load');

    const testConfig = { version: '1.0' } as any;
    await configExposed.saveConfig(testConfig);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('config:save', testConfig);
  });

  it('should route windowControl methods to ipcRenderer.invoke', async () => {
    await import('./preload');
    
    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const windowExposed = mockCalls.find(call => call[0] === 'windowControl')?.[1] as any;

    expect(windowExposed).toBeDefined();

    await windowExposed.hideQuickAccess();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:hide-quick-access');

    await windowExposed.openQuickCreate({ type: 'website', domain: 'github.com' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:open-quick-create', { type: 'website', domain: 'github.com' });

    await windowExposed.openQuickCreate();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:open-quick-create');

    await windowExposed.hideQuickCreate();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:hide-quick-create');

    await windowExposed.resizeQuickCreate(360);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:resize-quick-create', 360);

    await windowExposed.getQuickCreateDraft();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('quick-create:get-draft');

    await windowExposed.openDashboard();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:open-dashboard');

    await windowExposed.openDashboard({ action: 'edit', path: 'foo/bar' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:open-dashboard', { action: 'edit', path: 'foo/bar' });

    const unsubQc = windowExposed.onShowQuickCreate(vi.fn());
    expect(ipcRenderer.on).toHaveBeenCalledWith('quick-create:show', expect.any(Function));
    unsubQc();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('quick-create:show', expect.any(Function));

    const unsubDash = windowExposed.onDashboardAction(vi.fn());
    expect(ipcRenderer.on).toHaveBeenCalledWith('dashboard:action', expect.any(Function));
    unsubDash();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('dashboard:action', expect.any(Function));

    await windowExposed.minimize();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:minimize');

    await windowExposed.maximize();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:maximize');

    await windowExposed.close();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:close', undefined);

    await windowExposed.close(true);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:close', true);

    await windowExposed.hidePwgen();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('win:hide-pwgen');

    await windowExposed.openExternal('https://example.com');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('shell:open-external', 'https://example.com');

    vi.mocked(webUtils.getPathForFile).mockReturnValueOnce('/mock/dropped/secret.pdf');
    const mockFile = new File(['abc'], 'secret.pdf', { type: 'application/pdf' });
    expect(windowExposed.getPathForFile(mockFile)).toBe('/mock/dropped/secret.pdf');
    expect(webUtils.getPathForFile).toHaveBeenCalledWith(mockFile);

    vi.mocked(webUtils.getPathForFile).mockImplementationOnce(() => {
      throw new Error('webUtils unavailable');
    });
    const fallbackFile = Object.assign(new File(['abc'], 'legacy.txt'), { path: '/legacy/path.txt' });
    expect(windowExposed.getPathForFile(fallbackFile)).toBe('/legacy/path.txt');

    // Test gopass.pwgen
    const gopassExposed = mockCalls.find(call => call[0] === 'gopass')?.[1] as any;
    vi.mocked(ipcRenderer.invoke).mockResolvedValueOnce('gen_pwd');
    const pwd = await gopassExposed.pwgen('20 -n');
    expect(pwd).toBe('gen_pwd');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:pwgen', '20 -n');

    // Test Velopack update bridge methods
    await gopassExposed.getUpdateStatus();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:update:status');

    await gopassExposed.downloadUpdate();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:update:download');

    await gopassExposed.applyUpdate();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:update:apply');

    await gopassExposed.previewUpdateSplash();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gopass:update:preview-splash');

    const unsubStatus = gopassExposed.onUpdateStatus(vi.fn());
    expect(ipcRenderer.on).toHaveBeenCalledWith('gopass:update:status', expect.any(Function));
    unsubStatus();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('gopass:update:status', expect.any(Function));
  });

  it('should route pinentry methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const pinentryExposed = mockCalls.find(call => call[0] === 'pinentry')?.[1] as any;
    expect(pinentryExposed).toBeDefined();

    await pinentryExposed.getActivePrompt();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('pinentry:get-active');

    await pinentryExposed.resize(440);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('pinentry:resize', 440);

    await pinentryExposed.respond({ ok: true, pin: 'abc' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('pinentry:respond', { ok: true, pin: 'abc' });

    await pinentryExposed.getStatus();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('pinentry:status');

    await pinentryExposed.testPrompt();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('pinentry:test');
  });

  it('should route gatekeeper methods and listeners to ipcRenderer', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const gatekeeperExposed = mockCalls.find(call => call[0] === 'gatekeeper')?.[1] as any;
    expect(gatekeeperExposed).toBeDefined();

    const unsubPrompt = gatekeeperExposed.onPrompt(vi.fn());
    expect(ipcRenderer.on).toHaveBeenCalledWith('gatekeeper:prompt', expect.any(Function));
    unsubPrompt();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('gatekeeper:prompt', expect.any(Function));

    const unsubDismiss = gatekeeperExposed.onDismiss(vi.fn());
    expect(ipcRenderer.on).toHaveBeenCalledWith('gatekeeper:dismiss', expect.any(Function));
    unsubDismiss();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('gatekeeper:dismiss', expect.any(Function));

    await gatekeeperExposed.getActivePrompt();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gatekeeper:get-active');

    await gatekeeperExposed.resize(480);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gatekeeper:resize', 480);

    await gatekeeperExposed.respond({ id: 'p1', ok: true, decision: 'approved' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gatekeeper:respond', {
      id: 'p1',
      ok: true,
      decision: 'approved',
    });

    await gatekeeperExposed.getStatus();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gatekeeper:status');

    await gatekeeperExposed.testPrompt();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gatekeeper:test');

    const bioPayload = { reason: 'Unlock vault', mechanism: 'windows-hello' };
    await gatekeeperExposed.requestBiometric(bioPayload);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('gatekeeper:request-biometric', bioPayload);

    const consentPayload = {
      targetHandle: 'void://prod/token',
      allowedHosts: ['api.example.com'],
      injectMode: 'http_header',
      requestedTtlSeconds: 300,
    };
    const caller = { pid: 1234, verified: true, transport: 'named-pipe' };
    await gatekeeperExposed.requestAgentConsent(consentPayload, caller);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith(
      'gatekeeper:request-agent-consent',
      consentPayload,
      caller
    );
  });

  it('should route security methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const securityExposed = mockCalls.find(call => call[0] === 'security')?.[1] as any;
    expect(securityExposed).toBeDefined();

    await securityExposed.getPostureAudit();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('security:posture-audit');

    await securityExposed.hardenGpgAgentTtl();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('security:harden-gpg-agent-ttl');

    await securityExposed.enableVoidPinentry();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('security:enable-pinentry-void');

    const touchReq = { policy: 'on', adminPin: '12345678', slot: 'dec' };
    await securityExposed.setYubiKeyTouchPolicy(touchReq);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('security:set-yubikey-touch', touchReq);

    await securityExposed.installTool('ykman');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('security:install-tool', 'ykman');

    await securityExposed.getToolCatalog();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('security:tool-catalog');
  });

  it('should expose fileTokens IPC bridge and NOT expose gpg.readFileBase64', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const gpgExposed = mockCalls.find(call => call[0] === 'gpg')?.[1] as any;
    expect(gpgExposed).toBeDefined();
    expect(gpgExposed).not.toHaveProperty('readFileBase64');

    const fileTokensExposed = mockCalls.find(call => call[0] === 'fileTokens')?.[1] as any;
    expect(fileTokensExposed).toBeDefined();

    await fileTokensExposed.selectFile();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('file-token:select');

    await fileTokensExposed.readBase64('tok123');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('file-token:read-base64', 'tok123');

    await fileTokensExposed.release('tok123');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('file-token:release', 'tok123');
  });

  it('should route voidDrop methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const voidDropExposed = mockCalls.find(call => call[0] === 'voidDrop')?.[1] as any;
    expect(voidDropExposed).toBeDefined();

    await voidDropExposed.list();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('void-drop:list');

    const rec = { sessionId: 's1' };
    await voidDropExposed.upsert(rec, 'YWJj');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('void-drop:upsert', rec, 'YWJj');

    await voidDropExposed.update('s1', { status: 'connecting' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('void-drop:update', 's1', { status: 'connecting' });

    await voidDropExposed.consume('s1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('void-drop:consume', 's1');

    await voidDropExposed.remove('s1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('void-drop:remove', 's1');

    await voidDropExposed.clear();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('void-drop:clear');

    await voidDropExposed.getFileBytesBase64('s1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('void-drop:get-file-bytes', 's1');

    await voidDropExposed.listSigningIdentities();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('voidDrop:list-signing-identities');

    const signReq = {
      payloadBase64: 'YWJj',
      algorithm: 'ed25519-ssh',
      identityId: 'void-local:SHA256:abc',
    };
    await voidDropExposed.signPayload(signReq);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('voidDrop:sign', signReq);

    const encryptReq = { payloadBase64: 'YWJj', mode: 'age-pq', recipient: 'age1pq1qqqqqqqqqqqqqqqq' };
    await voidDropExposed.encryptForRecipient(encryptReq);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('voidDrop:encrypt-recipient', encryptReq);

    const openPgpSignReq = { payloadBase64: 'YWJj', keyId: 'ABCD1234' };
    await voidDropExposed.signOpenPgp(openPgpSignReq);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('voidDrop:sign-openpgp', openPgpSignReq);

    const unsub = voidDropExposed.onChanged(vi.fn());
    expect(ipcRenderer.on).toHaveBeenCalledWith('void-drop:changed', expect.any(Function));
    unsub();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('void-drop:changed', expect.any(Function));
  });

  it('should route vault generateAgePqKey and inspectIdentityToken to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const vaultExposed = mockCalls.find(call => call[0] === 'vault')?.[1] as any;
    expect(vaultExposed).toBeDefined();

    await vaultExposed.generateAgePqKey({ kind: 'primary', vaultAlias: 'personal-pq' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:generate-age-pq-key', {
      kind: 'primary',
      vaultAlias: 'personal-pq',
    });

    await vaultExposed.inspectIdentityToken('tok-abc');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:inspect-identity-token', 'tok-abc');

    await vaultExposed.listYubiKeySlots();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:yubikey-list');

    await vaultExposed.useExistingYubiKeySlot({ serial: '1234', slot: '2', recipient: 'age1tagpq1abc' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:yubikey-use-existing', {
      serial: '1234',
      slot: '2',
      recipient: 'age1tagpq1abc',
    });

    await vaultExposed.startYubiKeyProvision({ name: 'Void PQ' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:yubikey-provision-start', { name: 'Void PQ' });

    await vaultExposed.respondYubiKeyProvision('123456');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:yubikey-provision-respond', '123456');

    await vaultExposed.cancelYubiKeyProvision();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:yubikey-provision-cancel');

    await vaultExposed.launchYubiKeyTerminalFallback({ name: 'Void PQ' });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:yubikey-provision-terminal-fallback', {
      name: 'Void PQ',
    });

    await vaultExposed.testUnlock('vault-1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('vault:test-unlock', 'vault-1');
  });

  it('should route window.audit methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const auditExposed = mockCalls.find(call => call[0] === 'audit')?.[1] as any;
    expect(auditExposed).toBeDefined();

    await auditExposed.query();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('audit:query');

    const filter = { caller: 'dashboard', newestFirst: true };
    await auditExposed.query(filter);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('audit:query', filter);

    await auditExposed.verify();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('audit:verify');

    await auditExposed.export();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('audit:export');

    await auditExposed.rotate();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('audit:rotate');

    await auditExposed.getStats();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('audit:stats');
  });

  it('should route window.broker methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const brokerExposed = mockCalls.find(call => call[0] === 'broker')?.[1] as any;
    expect(brokerExposed).toBeDefined();

    await brokerExposed.getPolicy('void://gopass/api/openai');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:get-policy', 'void://gopass/api/openai');

    const policy = { brokerable: true, allowed_hosts: ['api.openai.com'] };
    await brokerExposed.setPolicy('void://gopass/api/openai', policy);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:set-policy', 'void://gopass/api/openai', policy);

    await brokerExposed.deletePolicy('void://gopass/api/openai');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:delete-policy', 'void://gopass/api/openai');

    await brokerExposed.listBrokerable();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:list-brokerable');

    await brokerExposed.listLeases();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:list-leases');

    await brokerExposed.revokeLease('lease-1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:revoke-lease', 'lease-1');

    await brokerExposed.revokeAllLeases();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:revoke-all-leases');

    const req = { handle: 'void://work/api', method: 'GET', url: 'https://api.example.com/v1/me' };
    await brokerExposed.httpRequest(req);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('broker:http-request', req);
  });

  it('should route window.ai methods to ipcRenderer.invoke and subscribe to stream events', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const aiExposed = mockCalls.find(call => call[0] === 'ai')?.[1] as any;
    expect(aiExposed).toBeDefined();

    await aiExposed.getStatus();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:status');

    await aiExposed.listProviders();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:list-providers');

    await aiExposed.getConfig();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:get-config');

    const aiCfg = { enabled: true, tier1Provider: 'embedded-micro' };
    await aiExposed.updateConfig(aiCfg);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:update-config', aiCfg);

    await aiExposed.confirmCloudCapability('draft_policy');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:confirm-cloud-capability', 'draft_policy');

    const ctx = { tier: 1, capability: 'embed', allowCloud: false };
    await aiExposed.embed(['hello'], ctx);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:embed', ['hello'], ctx);

    await aiExposed.completeStructured('sys', 'user', 'schema-v1', ctx);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith(
      'ai:complete-structured',
      'sys',
      'user',
      'schema-v1',
      ctx
    );

    await aiExposed.startStream('sys', 'user', ctx);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:stream-start', 'sys', 'user', ctx);

    await aiExposed.cancelStream('stream-1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:stream-cancel', 'stream-1');

    const cb = vi.fn();
    const unsub = aiExposed.onStreamEvent(cb);
    expect(ipcRenderer.on).toHaveBeenCalledWith('ai:stream-event', expect.any(Function));
    unsub();
    expect(ipcRenderer.removeListener).toHaveBeenCalledWith('ai:stream-event', expect.any(Function));

    await aiExposed.taxonomyAnalyze('vault-main');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:taxonomy-analyze', 'vault-main');

    await aiExposed.taxonomyAnalyze('vault-main', { allowCloud: true });
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:taxonomy-analyze', 'vault-main', {
      allowCloud: true,
    });

    await aiExposed.taxonomyApply('vault-main', []);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:taxonomy-apply', 'vault-main', []);

    await aiExposed.taxonomyRollback('vault-main', 'ref-1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:taxonomy-rollback', 'vault-main', 'ref-1');

    await aiExposed.taxonomyGetLastRefactor('vault-main');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:taxonomy-last-refactor', 'vault-main');

    await aiExposed.semanticSearch('austin staging postgres');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:index-search', 'austin staging postgres');

    await aiExposed.semanticSearch('home router wifi', 5, 'vault-1');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('ai:index-search', 'home router wifi', {
      topK: 5,
      vaultId: 'vault-1',
    });

    await aiExposed.parseIntentCommand('/share work/aws for 1h signed');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith(
      'ai:parse-intent-command',
      '/share work/aws for 1h signed'
    );
  });

  it('should route window.firewall methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const fwExposed = mockCalls.find(call => call[0] === 'firewall')?.[1] as any;
    expect(fwExposed).toBeDefined();

    await fwExposed.getStatus();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('firewall:status');
  });

  it('should route window.workflows methods to ipcRenderer.invoke', async () => {
    await import('./preload');

    const mockCalls = vi.mocked(contextBridge.exposeInMainWorld).mock.calls;
    const wfExposed = mockCalls.find(call => call[0] === 'workflows')?.[1] as any;
    expect(wfExposed).toBeDefined();

    await wfExposed.selectRepoDirectory();
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('workflows:select-repo-directory');

    await wfExposed.repoOnboardingScan('/repo/app');
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('workflows:repo-onboarding-scan', '/repo/app');

    const previewInput = { dirPath: '/repo/app', mappings: [], writeMcpConfig: true };
    await wfExposed.repoOnboardingPreview(previewInput);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('workflows:repo-onboarding-preview', previewInput);

    const executePlan = { dirPath: '/repo/app', mappings: [], writeMcpConfig: true, confirmed: true };
    await wfExposed.repoOnboardingExecute(executePlan);
    expect(ipcRenderer.invoke).toHaveBeenCalledWith('workflows:repo-onboarding-execute', executePlan);
  });
});
