import { contextBridge, ipcRenderer, webUtils } from 'electron';
import type { SecretData } from './gopass';
import type { AppConfig, VoidDropRecord } from './config';
import type { VoidDropConsumeResult } from './voidDropStore';
import type { PinentryRequest, PinentryResponse } from './pinentryServer';
import type { PinentryStatus } from './pinentryInstaller';
import type { SecurityPostureReport } from './securityPosture';
import type { UpdateStatus } from './updater';
import type { FileTokenInfo } from './fileTokenStore';
import type { QuickCreateDraft, DashboardAction } from '../renderer/utils/quickCreate';
import type { SecretField } from './clipboardSecurity';

contextBridge.exposeInMainWorld('gopass', {
  listSecrets: (): Promise<string[]> => ipcRenderer.invoke('gopass:list'),
  showSecret: (path: string): Promise<SecretData> => ipcRenderer.invoke('gopass:show', path),
  insertSecret: (
    path: string,
    password: string,
    metadata: Record<string, string>,
    rawBody: string
  ): Promise<void> => ipcRenderer.invoke('gopass:insert', path, password, metadata, rawBody),
  quickCreateSecret: (
    path: string,
    password: string,
    metadata: Record<string, string>,
    rawBody: string
  ): Promise<void> => ipcRenderer.invoke('gopass:quick-create', path, password, metadata, rawBody),
  deleteSecret: (path: string): Promise<void> => ipcRenderer.invoke('gopass:delete', path),
  syncSecrets: (): Promise<void> => ipcRenderer.invoke('gopass:sync'),
  pwgen: (argsStr: string): Promise<string> => ipcRenderer.invoke('gopass:pwgen', argsStr),
  listMounts: (): Promise<any[]> => ipcRenderer.invoke('gopass:mounts:list'),
  addMount: (alias: string, path: string): Promise<void> => ipcRenderer.invoke('gopass:mounts:add', alias, path),
  removeMount: (alias: string): Promise<void> => ipcRenderer.invoke('gopass:mounts:remove', alias),
  readBinarySecret: (secretPath: string): Promise<string> => ipcRenderer.invoke('gopass:binary:read', secretPath),
  importBinarySecret: (secretPath: string, localPath: string): Promise<void> => ipcRenderer.invoke('gopass:binary:import', secretPath, localPath),
  exportBinarySecret: (secretPath: string, filename: string): Promise<void> => ipcRenderer.invoke('gopass:binary:export', secretPath, filename),
  getVersion: (): Promise<string> => ipcRenderer.invoke('gopass:version'),
  checkForUpdates: (): Promise<{ updateAvailable: boolean; version?: string; status?: UpdateStatus; error?: string }> => ipcRenderer.invoke('gopass:update:check'),
  getUpdateStatus: (): Promise<UpdateStatus> => ipcRenderer.invoke('gopass:update:status'),
  downloadUpdate: (): Promise<UpdateStatus> => ipcRenderer.invoke('gopass:update:download'),
  applyUpdate: (): Promise<void> => ipcRenderer.invoke('gopass:update:apply'),
  installUpdate: (url?: string): Promise<void> => ipcRenderer.invoke('gopass:update:install', url),
  previewUpdateSplash: (): Promise<void> => ipcRenderer.invoke('gopass:update:preview-splash'),
  onUpdateStatus: (callback: (status: UpdateStatus) => void) => {
    const listener = (_event: any, status: UpdateStatus) => callback(status);
    ipcRenderer.on('gopass:update:status', listener);
    return () => {
      ipcRenderer.removeListener('gopass:update:status', listener);
    };
  },
  onUpdateProgress: (callback: (progress: number) => void) => {
    const listener = (_event: any, data: { progress: number }) => callback(data.progress);
    ipcRenderer.on('gopass:update:progress', listener);
    return () => {
      ipcRenderer.removeListener('gopass:update:progress', listener);
    };
  },
  onSecretsChanged: (callback: (secretPath: string) => void) => {
    const listener = (_event: any, secretPath: string) => callback(secretPath);
    ipcRenderer.on('gopass:secrets-changed', listener);
    return () => {
      ipcRenderer.removeListener('gopass:secrets-changed', listener);
    };
  }
});

contextBridge.exposeInMainWorld('config', {
  loadConfig: (): Promise<AppConfig> => ipcRenderer.invoke('config:load'),
  saveConfig: (config: AppConfig): Promise<void> => ipcRenderer.invoke('config:save', config),
  onConfigChanged: (callback: (config: AppConfig) => void) => {
    const listener = (_event: any, newConfig: AppConfig) => callback(newConfig);
    ipcRenderer.on('config:changed', listener);
    return () => {
      ipcRenderer.removeListener('config:changed', listener);
    };
  }
});

contextBridge.exposeInMainWorld('windowControl', {
  hideQuickAccess: (): Promise<void> => ipcRenderer.invoke('win:hide-quick-access'),
  openQuickCreate: (draft?: QuickCreateDraft): Promise<void> =>
    draft !== undefined
      ? ipcRenderer.invoke('win:open-quick-create', draft)
      : ipcRenderer.invoke('win:open-quick-create'),
  hideQuickCreate: (): Promise<void> => ipcRenderer.invoke('win:hide-quick-create'),
  resizeQuickCreate: (height: number): Promise<void> => ipcRenderer.invoke('win:resize-quick-create', height),
  getQuickCreateDraft: (): Promise<QuickCreateDraft | null> => ipcRenderer.invoke('quick-create:get-draft'),
  openDashboard: (action?: DashboardAction): Promise<void> =>
    action !== undefined
      ? ipcRenderer.invoke('win:open-dashboard', action)
      : ipcRenderer.invoke('win:open-dashboard'),
  minimize: (): Promise<void> => ipcRenderer.invoke('win:minimize'),
  maximize: (): Promise<void> => ipcRenderer.invoke('win:maximize'),
  close: (reallyQuit?: boolean): Promise<void> => ipcRenderer.invoke('win:close', reallyQuit),
  hidePwgen: (): Promise<void> => ipcRenderer.invoke('win:hide-pwgen'),
  selectDirectory: (): Promise<string | null> => ipcRenderer.invoke('win:select-directory'),
  openExternal: (url: string): Promise<boolean> => ipcRenderer.invoke('shell:open-external', url),
  getPathForFile: (file: File): string => {
    try {
      if (webUtils && typeof webUtils.getPathForFile === 'function') {
        return webUtils.getPathForFile(file);
      }
    } catch {
      // Fallback for mock/test environments where webUtils.getPathForFile is unavailable
    }
    return (file as any)?.path || '';
  },
  onShowQuickAccess: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('quick-access:show', listener);
    return () => {
      ipcRenderer.removeListener('quick-access:show', listener);
    };
  },
  onShowQuickCreate: (callback: (draft: QuickCreateDraft) => void) => {
    const listener = (_event: any, draft: QuickCreateDraft) => callback(draft);
    ipcRenderer.on('quick-create:show', listener);
    return () => {
      ipcRenderer.removeListener('quick-create:show', listener);
    };
  },
  onDashboardAction: (callback: (action: DashboardAction) => void) => {
    const listener = (_event: any, action: DashboardAction) => callback(action);
    ipcRenderer.on('dashboard:action', listener);
    return () => {
      ipcRenderer.removeListener('dashboard:action', listener);
    };
  },
  onShowPwgen: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('pwgen:show', listener);
    return () => {
      ipcRenderer.removeListener('pwgen:show', listener);
    };
  },
  onSystemResume: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('system:resume', listener);
    return () => {
      ipcRenderer.removeListener('system:resume', listener);
    };
  },
  onPurgeVolatileState: (callback: () => void) => {
    const listener = () => callback();
    ipcRenderer.on('security:purge-volatile-state', listener);
    return () => {
      ipcRenderer.removeListener('security:purge-volatile-state', listener);
    };
  },
});

contextBridge.exposeInMainWorld('vault', {
  copyField: (secretPath: string, field: SecretField): Promise<{ ok: boolean; copied: boolean }> =>
    ipcRenderer.invoke('vault:copy-field', secretPath, field),
});

contextBridge.exposeInMainWorld('clipboard', {
  writeText: (text: string, isPassword?: boolean): Promise<void> => ipcRenderer.invoke('clipboard:write', text, isPassword),
});

contextBridge.exposeInMainWorld('gpg', {
  check: (): Promise<{ available: boolean; version?: string; secretKeyCount: number; publicKeyCount: number; error?: string }> => ipcRenderer.invoke('gpg:check'),
  listKeys: (): Promise<Array<{ keyId: string; uid: string }>> => ipcRenderer.invoke('gpg:list-keys'),
  sign: (payload: string): Promise<string> => ipcRenderer.invoke('gpg:sign', payload),
  signDetached: (payloadBase64: string): Promise<string> => ipcRenderer.invoke('gpg:sign-detached', payloadBase64),
  encrypt: (payloadBase64: string, recipientKeyId: string): Promise<string> => ipcRenderer.invoke('gpg:encrypt', payloadBase64, recipientKeyId),
});

contextBridge.exposeInMainWorld('fileTokens', {
  selectFile: (): Promise<FileTokenInfo | null> => ipcRenderer.invoke('file-token:select'),
  readBase64: (token: string): Promise<string> => ipcRenderer.invoke('file-token:read-base64', token),
  release: (token: string): Promise<void> => ipcRenderer.invoke('file-token:release', token),
});

contextBridge.exposeInMainWorld('pinentry', {
  onPrompt: (callback: (req: PinentryRequest) => void) => {
    const listener = (_event: any, req: PinentryRequest) => callback(req);
    ipcRenderer.on('pinentry:prompt', listener);
    return () => {
      ipcRenderer.removeListener('pinentry:prompt', listener);
    };
  },
  getActivePrompt: (): Promise<PinentryRequest | null> => ipcRenderer.invoke('pinentry:get-active'),
  resize: (height: number): Promise<void> => ipcRenderer.invoke('pinentry:resize', height),
  respond: (response: PinentryResponse): Promise<void> => ipcRenderer.invoke('pinentry:respond', response),
  getStatus: (): Promise<PinentryStatus> => ipcRenderer.invoke('pinentry:status'),
  testPrompt: (): Promise<{ ok: boolean; error?: string }> => ipcRenderer.invoke('pinentry:test'),
});

contextBridge.exposeInMainWorld('security', {
  getPostureAudit: (): Promise<SecurityPostureReport> => ipcRenderer.invoke('security:posture-audit'),
});

contextBridge.exposeInMainWorld('voidDrop', {
  list: (): Promise<VoidDropRecord[]> => ipcRenderer.invoke('void-drop:list'),
  upsert: (record: VoidDropRecord, fileBytesBase64?: string): Promise<VoidDropRecord> =>
    ipcRenderer.invoke('void-drop:upsert', record, fileBytesBase64),
  update: (sessionId: string, patch: Partial<VoidDropRecord>): Promise<VoidDropRecord | null> =>
    ipcRenderer.invoke('void-drop:update', sessionId, patch),
  consume: (sessionId: string): Promise<VoidDropConsumeResult | null> =>
    ipcRenderer.invoke('void-drop:consume', sessionId),
  remove: (sessionId: string): Promise<boolean> => ipcRenderer.invoke('void-drop:remove', sessionId),
  clear: (): Promise<number> => ipcRenderer.invoke('void-drop:clear'),
  getFileBytesBase64: (sessionId: string): Promise<string | null> =>
    ipcRenderer.invoke('void-drop:get-file-bytes', sessionId),
  onChanged: (callback: (drops: VoidDropRecord[]) => void) => {
    const listener = (_event: any, drops: VoidDropRecord[]) => callback(drops);
    ipcRenderer.on('void-drop:changed', listener);
    return () => {
      ipcRenderer.removeListener('void-drop:changed', listener);
    };
  },
});
