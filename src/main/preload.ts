import { contextBridge, ipcRenderer, webUtils } from 'electron';
import type { SecretData, MergeSecretPayload, MergeSecretResult } from './gopass';
import type { AppConfig, VoidDropRecord } from './config';
import type {
  VoidDropConsumeResult,
  VoidDropEncryptRecipientRequest,
  VoidDropEncryptRecipientResult,
  VoidDropSignOpenPgpRequest,
} from './voidDropStore';
import type { VoidDropSenderSignatureLayer } from './voidDropEnvelope';
import type { SigningAlgorithmStatus } from './crypto/signingProvider';
import type { PinentryRequest, PinentryResponse } from './pinentryServer';
import type { PinentryStatus } from './pinentryInstaller';
import type { TotpCodeResult, TotpConfig, TotpEncoder } from './totp';
import type { DecodedMigrationBatch, EncodedMigrationResult } from './googleAuthMigration';
import type {
  AgentConsentPromptPayload,
  BiometricPromptPayload,
  CallerAttribution,
  GatekeeperPromptRequest,
  GatekeeperPromptResponse,
} from './gatekeeper/types';
import type { SecurityPostureReport } from './securityPosture';
import type {
  HardenGpgAgentTtlResult,
  SetYubiKeyTouchPolicyRequest,
  SetYubiKeyTouchPolicyResult,
} from './securityActions';
import type {
  InstallableToolId,
  ToolCatalogEntry,
  ToolInstallResult,
} from './toolInstaller';
import type { UpdateStatus } from './updater';
import type { FileTokenInfo } from './fileTokenStore';
import type { QuickCreateDraft, DashboardAction } from '../renderer/utils/quickCreate';
import type { SecretField } from './clipboardSecurity';
import type {
  AuditChainVerificationResult,
  AuditLogEntry,
  AuditQueryFilter,
  AuditRotationResult,
  AuditStats,
} from './gatekeeper/auditLog';
import type {
  BrokerableEntryInfo,
  BrokerHttpRequestInput,
  BrokerHttpResponseResult,
  BrokerLease,
  CanonicalBrokerPolicy,
} from './broker/types';
import type {
  AiCapability,
  AiConfig,
  AiProviderSummary,
  AiRequestContext,
  AiStatusSnapshot,
  AiStreamEvent,
  IngestedEntryDraft,
} from './core/ai/types';
import type { IngestApproveResult, IngestParseResult } from './core/ai/ingestionService';
import type { SecurityBriefingSnapshot } from './core/ai/briefingService';
import type {
  DraftBrokerPolicyInput,
  DraftBrokerPolicyResult,
} from './core/ai/policyCopilot';
import type { FirewallStatusSnapshot } from './firewall/types';
import type { FirewallAllowlistRule } from './firewall/allowlistStore';
import type {
  FirewallInterceptAction,
  FirewallInterceptResolveResult,
  FirewallInterceptView,
} from './firewall/interceptController';
import type {
  DropPreflightRedactionResult,
  DropPreflightResult,
  DropPreflightScanInput,
} from './firewall/dropPreflightScanner';
import type { DestinationPermissionStatus } from './firewall/targetInspector';
import type { LocalContextSnapshot } from './firewall/contextAwareness';
import type { BrowserOriginReport, NormalizedOriginSnapshot } from './firewall/originBridge';
import type {
  IntegrationsStatusSnapshot,
  OriginBridgeRegistrationStatus,
  VoidCliInstallStatus,
} from './integrationsService';
import type {
  RepoOnboardingExecutePlan,
  RepoOnboardingExecuteResult,
  RepoOnboardingPreviewInput,
  RepoOnboardingPreviewResult,
  RepoOnboardingScanResult,
} from './workflows/repoOnboarding';
import type { DetectedLocalRuntime } from './core/ai/localRuntimeProvider';
import type {
  SemanticIndexProgressEvent,
  SemanticIndexSearchResult,
  SemanticIndexStatus,
} from './core/ai/semanticIndexManager';
import type { DocQaSessionSnapshot } from './core/ai/docQaService';
import type { ParsedIntentCommand } from './core/ai/intentCommandParser';
import type {
  RefactorReceipt,
  RollbackRefactorResult,
  TaxonomyAnalyzeOptions,
  TaxonomyOperation,
  TaxonomyPlan,
} from './core/ai/taxonomyService';
import type {
  ConstraintPwgenRequest,
  ConstraintPwgenResult,
  CryptoAdvisorRequest,
  CryptoAdvisorResponse,
  EmailMigrationIpcRequest,
  EmailMigrationPlan,
  IncidentPanicReport,
  IncidentPanicRequest,
  RotationCoachIpcRequest,
  RotationCoachPlan,
} from './workflows';
import type {
  MicroModelProgressEvent,
  MicroModelStatus,
} from './core/ai/modelDownloader';
import type {
  AddGitHubDeployKeyResult,
  BrokerPolicy,
  CloneVaultOptions,
  CloneVaultResult,
  CreateVaultOptions,
  DetachedSignature,
  GenerateAgePqKeyRequest,
  GenerateAgePqKeyResult,
  GhCliStatus,
  IdentityFileInspectionResult,
  IdentityInventory,
  MigrationFinalizePartialIpcResponse,
  MigrationPreflightIpcRequest,
  MigrationPreflightSummary,
  MigrationProgress,
  MigrationRetryFailedIpcRequest,
  MigrationRunIpcRequest,
  MigrationRunIpcResponse,
  MigrationSessionIpcRequest,
  MountVaultOptions,
  MoveBatchResult,
  MoveOperation,
  PolicyEscalationSummary,
  PreviewVaultReadmeOptions,
  RecipientInfo,
  ReleaseNotesInfo,
  RotateRecipientsResult,
  SetVaultRemoteOptions,
  SetVaultRemoteResult,
  SshKeyInfo,
  TestRemoteOptions,
  TestRemoteResult,
  VaultDescriptor,
  VaultEntry,
  VaultEntrySummary,
  VaultReadmeStatus,
  VaultRemoteInfo,
  VaultTestUnlockResult,
  VcsCapabilities,
  WriteVaultReadmeOptions,
  WriteVaultReadmeResult,
  YubiKeyListResult,
  YubiKeyProvisionEvent,
  YubiKeyProvisionStartRequest,
  YubiKeyUseExistingRequest,
  YubiKeyUseExistingResult,
} from './core/types';

const warnedDeprecations = new Set<string>();

const DEPRECATION_REPLACEMENTS: Record<string, string> = {
  'gopass.listSecrets': 'migrate to window.vault.*',
  'gopass.showSecret': 'migrate to window.vault.*',
  'gopass.insertSecret': 'migrate to window.vault.*',
  'gopass.quickCreateSecret': 'migrate to window.vault.*',
  'gopass.deleteSecret': 'migrate to window.vault.*',
  'gopass.moveSecret': 'migrate to window.vault.moveEntry',
  'gopass.moveSecrets': 'migrate to window.vault.moveEntries',
  'gopass.syncSecrets': 'migrate to window.vault.*',
  'gopass.pwgen': 'migrate to window.vault.*',
  'gopass.listMounts': 'migrate to window.vault.listVaults() / multi-vault management',
  'gopass.addMount': 'migrate to window.vault.listVaults() / multi-vault management',
  'gopass.removeMount': 'migrate to window.vault.listVaults() / multi-vault management',
  'gopass.readBinarySecret': 'legacy gopass binary API; will move to window.vault streaming API',
  'gopass.importBinarySecret': 'legacy gopass binary API; will move to window.vault streaming API',
  'gopass.exportBinarySecret': 'legacy gopass binary API; will move to window.vault streaming API',
  'gopass.getVersion': 'legacy namespace; will move to a dedicated updater API',
  'gopass.checkForUpdates': 'legacy namespace; will move to a dedicated updater API',
  'gopass.getUpdateStatus': 'legacy namespace; will move to a dedicated updater API',
  'gopass.downloadUpdate': 'legacy namespace; will move to a dedicated updater API',
  'gopass.applyUpdate': 'legacy namespace; will move to a dedicated updater API',
  'gopass.installUpdate': 'legacy namespace; will move to a dedicated updater API',
  'gopass.previewUpdateSplash': 'legacy namespace; will move to a dedicated updater API',
  'gopass.onUpdateStatus': 'legacy namespace; will move to a dedicated updater API',
  'gopass.onUpdateProgress': 'legacy namespace; will move to a dedicated updater API',
  'gopass.onSecretsChanged': 'legacy namespace; will move to window.vault event API',
  'gpg.check': 'migrate to OpenPgpCryptoProvider / OpenPgpSigningProvider via main process',
  'gpg.listKeys': 'migrate to OpenPgpCryptoProvider / OpenPgpSigningProvider via main process',
  'gpg.sign': 'migrate to OpenPgpCryptoProvider / OpenPgpSigningProvider via main process',
  'gpg.signDetached': 'migrate to OpenPgpCryptoProvider / OpenPgpSigningProvider via main process',
  'gpg.encrypt': 'migrate to OpenPgpCryptoProvider / OpenPgpSigningProvider via main process',
};

function warnDeprecated(api: 'gopass' | 'gpg', method: string): void {
  const key = `${api}.${method}`;
  if (warnedDeprecations.has(key)) return;
  warnedDeprecations.add(key);
  const guidance =
    DEPRECATION_REPLACEMENTS[key] ??
    (api === 'gpg'
      ? 'migrate to OpenPgpCryptoProvider / OpenPgpSigningProvider via main process'
      : 'legacy namespace; slated for migration');
  console.warn(`[deprecated] window.${api}.${method} is deprecated; ${guidance}`);
}

contextBridge.exposeInMainWorld('gopass', {
  listSecrets: (): Promise<string[]> => {
    warnDeprecated('gopass', 'listSecrets');
    return ipcRenderer.invoke('gopass:list');
  },
  showSecret: (path: string): Promise<SecretData> => {
    warnDeprecated('gopass', 'showSecret');
    return ipcRenderer.invoke('gopass:show', path);
  },
  insertSecret: (
    path: string,
    password: string,
    metadata: Record<string, string>,
    rawBody: string,
    totpUri?: string
  ): Promise<void> => {
    warnDeprecated('gopass', 'insertSecret');
    return totpUri !== undefined
      ? ipcRenderer.invoke('gopass:insert', path, password, metadata, rawBody, totpUri)
      : ipcRenderer.invoke('gopass:insert', path, password, metadata, rawBody);
  },
  quickCreateSecret: (
    path: string,
    password: string,
    metadata: Record<string, string>,
    rawBody: string
  ): Promise<void> => {
    warnDeprecated('gopass', 'quickCreateSecret');
    return ipcRenderer.invoke('gopass:quick-create', path, password, metadata, rawBody);
  },
  deleteSecret: (path: string): Promise<void> => {
    warnDeprecated('gopass', 'deleteSecret');
    return ipcRenderer.invoke('gopass:delete', path);
  },
  moveSecret: (fromPath: string, toPath: string, force?: boolean): Promise<void> => {
    warnDeprecated('gopass', 'moveSecret');
    return ipcRenderer.invoke('gopass:move', fromPath, toPath, force);
  },
  moveSecrets: (moves: MoveOperation[], force?: boolean): Promise<MoveBatchResult> => {
    warnDeprecated('gopass', 'moveSecrets');
    return ipcRenderer.invoke('gopass:move-batch', moves, force);
  },
  mergeSecrets: (payload: MergeSecretPayload): Promise<MergeSecretResult> => {
    warnDeprecated('gopass', 'mergeSecrets');
    return ipcRenderer.invoke('gopass:merge', payload);
  },
  syncSecrets: (): Promise<void> => {
    warnDeprecated('gopass', 'syncSecrets');
    return ipcRenderer.invoke('gopass:sync');
  },
  pwgen: (argsStr: string): Promise<string> => {
    warnDeprecated('gopass', 'pwgen');
    return ipcRenderer.invoke('gopass:pwgen', argsStr);
  },
  listMounts: (): Promise<any[]> => {
    warnDeprecated('gopass', 'listMounts');
    return ipcRenderer.invoke('gopass:mounts:list');
  },
  addMount: (alias: string, path: string): Promise<void> => {
    warnDeprecated('gopass', 'addMount');
    return ipcRenderer.invoke('gopass:mounts:add', alias, path);
  },
  removeMount: (alias: string): Promise<void> => {
    warnDeprecated('gopass', 'removeMount');
    return ipcRenderer.invoke('gopass:mounts:remove', alias);
  },
  readBinarySecret: (secretPath: string): Promise<string> => {
    warnDeprecated('gopass', 'readBinarySecret');
    return ipcRenderer.invoke('gopass:binary:read', secretPath);
  },
  importBinarySecret: (secretPath: string, localPath: string): Promise<void> => {
    warnDeprecated('gopass', 'importBinarySecret');
    return ipcRenderer.invoke('gopass:binary:import', secretPath, localPath);
  },
  exportBinarySecret: (secretPath: string, filename: string): Promise<void> => {
    warnDeprecated('gopass', 'exportBinarySecret');
    return ipcRenderer.invoke('gopass:binary:export', secretPath, filename);
  },
  getVersion: (): Promise<string> => {
    warnDeprecated('gopass', 'getVersion');
    return ipcRenderer.invoke('gopass:version');
  },
  getReleaseNotes: (version?: string): Promise<ReleaseNotesInfo> =>
    ipcRenderer.invoke('app:get-release-notes', version),
  checkForUpdates: (): Promise<{ updateAvailable: boolean; version?: string; status?: UpdateStatus; error?: string }> => {
    warnDeprecated('gopass', 'checkForUpdates');
    return ipcRenderer.invoke('gopass:update:check');
  },
  getUpdateStatus: (): Promise<UpdateStatus> => {
    warnDeprecated('gopass', 'getUpdateStatus');
    return ipcRenderer.invoke('gopass:update:status');
  },
  downloadUpdate: (): Promise<UpdateStatus> => {
    warnDeprecated('gopass', 'downloadUpdate');
    return ipcRenderer.invoke('gopass:update:download');
  },
  applyUpdate: (): Promise<void> => {
    warnDeprecated('gopass', 'applyUpdate');
    return ipcRenderer.invoke('gopass:update:apply');
  },
  installUpdate: (url?: string): Promise<void> => {
    warnDeprecated('gopass', 'installUpdate');
    return ipcRenderer.invoke('gopass:update:install', url);
  },
  previewUpdateSplash: (): Promise<void> => {
    warnDeprecated('gopass', 'previewUpdateSplash');
    return ipcRenderer.invoke('gopass:update:preview-splash');
  },
  onUpdateStatus: (callback: (status: UpdateStatus) => void) => {
    warnDeprecated('gopass', 'onUpdateStatus');
    const listener = (_event: any, status: UpdateStatus) => callback(status);
    ipcRenderer.on('gopass:update:status', listener);
    return () => {
      ipcRenderer.removeListener('gopass:update:status', listener);
    };
  },
  onUpdateProgress: (callback: (progress: number) => void) => {
    warnDeprecated('gopass', 'onUpdateProgress');
    const listener = (_event: any, data: { progress: number }) => callback(data.progress);
    ipcRenderer.on('gopass:update:progress', listener);
    return () => {
      ipcRenderer.removeListener('gopass:update:progress', listener);
    };
  },
  onSecretsChanged: (callback: (secretPath: string) => void) => {
    warnDeprecated('gopass', 'onSecretsChanged');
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
  showQuickAccess: (): Promise<void> => ipcRenderer.invoke('win:show-quick-access'),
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
  copyField: (secretPath: string, field: SecretField, vaultId?: string): Promise<{ ok: boolean; copied: boolean }> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('vault:copy-field', secretPath, field, vaultId)
      : ipcRenderer.invoke('vault:copy-field', secretPath, field),
  listVaults: (): Promise<VaultDescriptor[]> => ipcRenderer.invoke('vault:list-vaults'),
  listEntries: (vaultId?: string): Promise<VaultEntrySummary[]> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('vault:list', vaultId)
      : ipcRenderer.invoke('vault:list'),
  getEntry: (vaultId: string, id: string): Promise<VaultEntry> =>
    ipcRenderer.invoke('vault:get', vaultId, id),
  cancelPendingGet: (): Promise<boolean> =>
    ipcRenderer.invoke('vault:cancel-pending-get'),
  putEntry: (vaultId: string, entry: VaultEntry): Promise<void> =>
    ipcRenderer.invoke('vault:put', vaultId, entry),
  deleteEntry: (vaultId: string, id: string): Promise<void> =>
    ipcRenderer.invoke('vault:delete', vaultId, id),
  moveEntry: (
    vaultId: string,
    fromId: string,
    toPath: string,
    force?: boolean
  ): Promise<void> => ipcRenderer.invoke('vault:move', vaultId, fromId, toPath, force),
  moveEntries: (
    vaultId: string,
    moves: MoveOperation[],
    force?: boolean
  ): Promise<MoveBatchResult> => ipcRenderer.invoke('vault:move-batch', vaultId, moves, force),
  sync: (vaultId?: string): Promise<void> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('vault:sync', vaultId)
      : ipcRenderer.invoke('vault:sync'),
  getRecipients: (vaultId: string): Promise<RecipientInfo[]> =>
    ipcRenderer.invoke('vault:recipients', vaultId),
  readBinary: (vaultId: string, id: string): Promise<string> =>
    ipcRenderer.invoke('vault:binary:read', vaultId, id),
  writeBinary: (vaultId: string, id: string, fileToken: string): Promise<void> =>
    ipcRenderer.invoke('vault:binary:write', vaultId, id, fileToken),
  exportBinary: (vaultId: string, id: string, filename: string): Promise<void> =>
    ipcRenderer.invoke('vault:binary:export', vaultId, id, filename),
  setIdentityFile: (vaultId: string, fileToken: string): Promise<VaultDescriptor> =>
    ipcRenderer.invoke('vault:set-identity-file', vaultId, fileToken),
  pwgen: (argsStr: string): Promise<string> => ipcRenderer.invoke('vault:pwgen', argsStr),
  getVcsCapabilities: (): Promise<VcsCapabilities> => ipcRenderer.invoke('vault:vcs-capabilities'),
  getDefaultVaultPath: (alias?: string): Promise<{ path: string }> =>
    alias !== undefined
      ? ipcRenderer.invoke('vault:get-default-path', alias)
      : ipcRenderer.invoke('vault:get-default-path'),
  ensureSshKey: (req: {
    keyId: string;
    label?: string;
    forceRegenerate?: boolean;
  }): Promise<SshKeyInfo> => ipcRenderer.invoke('vault:ssh-ensure-key', req),
  getGhCliStatus: (): Promise<GhCliStatus> => ipcRenderer.invoke('vault:ssh-gh-status'),
  addGitHubDeployKey: (req: {
    remoteUrl: string;
    publicKeyPath: string;
    title?: string;
  }): Promise<AddGitHubDeployKeyResult> =>
    ipcRenderer.invoke('vault:ssh-add-github-deploy-key', req),
  getRemote: (vaultId: string): Promise<VaultRemoteInfo> =>
    ipcRenderer.invoke('vault:get-remote', vaultId),
  setRemote: (options: SetVaultRemoteOptions): Promise<SetVaultRemoteResult> =>
    ipcRenderer.invoke('vault:set-remote', options),
  getReadmeStatus: (vaultId: string): Promise<VaultReadmeStatus> =>
    ipcRenderer.invoke('vault:readme-status', vaultId),
  previewReadme: (options: PreviewVaultReadmeOptions): Promise<VaultReadmeStatus> =>
    ipcRenderer.invoke('vault:readme-preview', options),
  writeReadme: (options: WriteVaultReadmeOptions): Promise<WriteVaultReadmeResult> =>
    ipcRenderer.invoke('vault:write-readme', options),
  testRemote: (options: TestRemoteOptions): Promise<TestRemoteResult> =>
    ipcRenderer.invoke('vault:test-remote', options),
  cloneVault: (options: CloneVaultOptions): Promise<CloneVaultResult> =>
    ipcRenderer.invoke('vault:clone', options),
  createVault: (options: CreateVaultOptions): Promise<VaultDescriptor> =>
    ipcRenderer.invoke('vault:create', options),
  mountVault: (options: MountVaultOptions): Promise<VaultDescriptor> =>
    ipcRenderer.invoke('vault:mount', options),
  unmountVault: (vaultId: string): Promise<boolean> =>
    ipcRenderer.invoke('vault:unmount', vaultId),
  setDefaultVault: (vaultId: string): Promise<void> =>
    ipcRenderer.invoke('vault:set-default', vaultId),
  listIdentities: (): Promise<IdentityInventory> => ipcRenderer.invoke('vault:identities'),
  addRecipient: (vaultId: string, recipient: string): Promise<RecipientInfo[]> =>
    ipcRenderer.invoke('vault:add-recipient', vaultId, recipient),
  removeRecipient: (vaultId: string, recipientId: string): Promise<RecipientInfo[]> =>
    ipcRenderer.invoke('vault:remove-recipient', vaultId, recipientId),
  rotateRecipients: (vaultId: string): Promise<RotateRecipientsResult> =>
    ipcRenderer.invoke('vault:rotate-recipients', vaultId),
  generateAgePqKey: (req: GenerateAgePqKeyRequest): Promise<GenerateAgePqKeyResult> =>
    ipcRenderer.invoke('vault:generate-age-pq-key', req),
  inspectIdentityToken: (token: string): Promise<IdentityFileInspectionResult> =>
    ipcRenderer.invoke('vault:inspect-identity-token', token),
  runMigrationPreflight: (req: MigrationPreflightIpcRequest): Promise<MigrationPreflightSummary> =>
    ipcRenderer.invoke('vault:migration-preflight', req),
  runMigration: (req: MigrationRunIpcRequest): Promise<MigrationRunIpcResponse> =>
    ipcRenderer.invoke('vault:migration-run', req),
  retryFailedMigrationEntries: (
    req: MigrationRetryFailedIpcRequest
  ): Promise<MigrationRunIpcResponse> =>
    ipcRenderer.invoke('vault:migration-retry-failed', req),
  finalizePartialMigration: (
    req: MigrationSessionIpcRequest
  ): Promise<MigrationFinalizePartialIpcResponse> =>
    ipcRenderer.invoke('vault:migration-finalize-partial', req),
  discardMigrationSession: (req?: MigrationSessionIpcRequest): Promise<boolean> =>
    req !== undefined
      ? ipcRenderer.invoke('vault:migration-discard-session', req)
      : ipcRenderer.invoke('vault:migration-discard-session'),
  cancelMigration: (): Promise<boolean> => ipcRenderer.invoke('vault:migration-cancel'),
  restoreMigrationYubiKeyTouch: (req?: {
    adminPin?: string;
  }): Promise<{ ok: boolean; policy?: string; error?: string }> =>
    req !== undefined
      ? ipcRenderer.invoke('vault:migration-restore-yubikey-touch', req)
      : ipcRenderer.invoke('vault:migration-restore-yubikey-touch'),
  onMigrationProgress: (callback: (progress: MigrationProgress) => void) => {
    const listener = (_event: any, progress: MigrationProgress) => callback(progress);
    ipcRenderer.on('vault:migration-progress', listener);
    return () => {
      ipcRenderer.removeListener('vault:migration-progress', listener);
    };
  },
  listYubiKeySlots: (): Promise<YubiKeyListResult> => ipcRenderer.invoke('vault:yubikey-list'),
  useExistingYubiKeySlot: (req: YubiKeyUseExistingRequest): Promise<YubiKeyUseExistingResult> =>
    ipcRenderer.invoke('vault:yubikey-use-existing', req),
  startYubiKeyProvision: (req?: YubiKeyProvisionStartRequest): Promise<{ ok: boolean; error?: string }> =>
    req !== undefined
      ? ipcRenderer.invoke('vault:yubikey-provision-start', req)
      : ipcRenderer.invoke('vault:yubikey-provision-start'),
  respondYubiKeyProvision: (value: string): Promise<boolean> =>
    ipcRenderer.invoke('vault:yubikey-provision-respond', value),
  cancelYubiKeyProvision: (): Promise<boolean> =>
    ipcRenderer.invoke('vault:yubikey-provision-cancel'),
  onYubiKeyProvisionEvent: (callback: (event: YubiKeyProvisionEvent) => void) => {
    const listener = (_event: any, payload: YubiKeyProvisionEvent) => callback(payload);
    ipcRenderer.on('vault:yubikey-provision-event', listener);
    return () => {
      ipcRenderer.removeListener('vault:yubikey-provision-event', listener);
    };
  },
  launchYubiKeyTerminalFallback: (req?: YubiKeyProvisionStartRequest): Promise<{ ok: boolean; command: string; error?: string }> =>
    req !== undefined
      ? ipcRenderer.invoke('vault:yubikey-provision-terminal-fallback', req)
      : ipcRenderer.invoke('vault:yubikey-provision-terminal-fallback'),
  testUnlock: (vaultId: string): Promise<VaultTestUnlockResult> =>
    ipcRenderer.invoke('vault:test-unlock', vaultId),
  getPendingPolicyEscalations: (vaultId: string): Promise<PolicyEscalationSummary[]> =>
    ipcRenderer.invoke('vault:policy-escalations', vaultId),
  approvePolicyEscalation: (vaultId: string, uuid: string): Promise<void> =>
    ipcRenderer.invoke('vault:approve-policy-escalation', vaultId, uuid),
  rejectPolicyEscalation: (vaultId: string, uuid: string): Promise<void> =>
    ipcRenderer.invoke('vault:reject-policy-escalation', vaultId, uuid),
});

contextBridge.exposeInMainWorld('clipboard', {
  writeText: (text: string, isPassword?: boolean): Promise<void> => ipcRenderer.invoke('clipboard:write', text, isPassword),
});

contextBridge.exposeInMainWorld('gpg', {
  check: (): Promise<{ available: boolean; version?: string; secretKeyCount: number; publicKeyCount: number; error?: string }> => {
    warnDeprecated('gpg', 'check');
    return ipcRenderer.invoke('gpg:check');
  },
  listKeys: (): Promise<Array<{ keyId: string; uid: string }>> => {
    warnDeprecated('gpg', 'listKeys');
    return ipcRenderer.invoke('gpg:list-keys');
  },
  sign: (payload: string): Promise<string> => {
    warnDeprecated('gpg', 'sign');
    return ipcRenderer.invoke('gpg:sign', payload);
  },
  signDetached: (payloadBase64: string): Promise<string> => {
    warnDeprecated('gpg', 'signDetached');
    return ipcRenderer.invoke('gpg:sign-detached', payloadBase64);
  },
  encrypt: (payloadBase64: string, recipientKeyId: string): Promise<string> => {
    warnDeprecated('gpg', 'encrypt');
    return ipcRenderer.invoke('gpg:encrypt', payloadBase64, recipientKeyId);
  },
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

contextBridge.exposeInMainWorld('totp', {
  parse: (input: string, defaults?: { issuer?: string; account?: string }): Promise<TotpConfig> =>
    ipcRenderer.invoke('totp:parse', input, defaults),
  buildUri: (config: TotpConfig): Promise<string> =>
    ipcRenderer.invoke('totp:build-uri', config),
  generate: (uriOrConfig: TotpConfig | string): Promise<TotpCodeResult> =>
    ipcRenderer.invoke('totp:generate', uriOrConfig),
  generateQr: (text: string): Promise<string> =>
    ipcRenderer.invoke('totp:generate-qr', text),
  decodeMigration: (uri: string): Promise<DecodedMigrationBatch> =>
    ipcRenderer.invoke('totp:decode-migration', uri),
  encodeMigration: (uris: string[]): Promise<EncodedMigrationResult> =>
    ipcRenderer.invoke('totp:encode-migration', uris),
  decodeQrImage: (imageBase64: string): Promise<string | null> =>
    ipcRenderer.invoke('totp:decode-qr-image', imageBase64),
  decodeQrRgba: (data: Uint8Array, width: number, height: number): Promise<string | null> =>
    ipcRenderer.invoke('totp:decode-qr-rgba', { data, width, height }),
  copyCodeForSecret: (
    secretPath: string,
    vaultId?: string
  ): Promise<{ copied: boolean; code?: string; remainingSeconds?: number; period?: number; reason?: string }> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('totp:copy-for-secret', secretPath, vaultId)
      : ipcRenderer.invoke('totp:copy-for-secret', secretPath),
  previewCodeForSecret: (
    secretPath: string,
    vaultId?: string
  ): Promise<{
    hasTotp: boolean;
    code?: string;
    formattedCode?: string;
    nextCode?: string;
    nextFormattedCode?: string;
    remainingSeconds?: number;
    period?: number;
    encoder?: TotpEncoder;
    issuer?: string;
    account?: string;
    reason?: string;
  }> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('totp:preview-for-secret', secretPath, vaultId)
      : ipcRenderer.invoke('totp:preview-for-secret', secretPath),
});

contextBridge.exposeInMainWorld('gatekeeper', {
  onPrompt: (callback: (req: GatekeeperPromptRequest) => void) => {
    const listener = (_event: any, req: GatekeeperPromptRequest) => callback(req);
    ipcRenderer.on('gatekeeper:prompt', listener);
    return () => {
      ipcRenderer.removeListener('gatekeeper:prompt', listener);
    };
  },
  onDismiss: (callback: (payload: { id?: string }) => void) => {
    const listener = (_event: any, payload: { id?: string }) => callback(payload);
    ipcRenderer.on('gatekeeper:dismiss', listener);
    return () => {
      ipcRenderer.removeListener('gatekeeper:dismiss', listener);
    };
  },
  getActivePrompt: (): Promise<GatekeeperPromptRequest | null> => ipcRenderer.invoke('gatekeeper:get-active'),
  resize: (height: number): Promise<void> => ipcRenderer.invoke('gatekeeper:resize', height),
  respond: (response: GatekeeperPromptResponse): Promise<void> => ipcRenderer.invoke('gatekeeper:respond', response),
  hideHint: (): Promise<void> => ipcRenderer.invoke('gatekeeper:hide-hint'),
  getStatus: (): Promise<PinentryStatus> => ipcRenderer.invoke('gatekeeper:status'),
  testPrompt: (): Promise<{ ok: boolean; error?: string }> => ipcRenderer.invoke('gatekeeper:test'),
  requestBiometric: (payload: BiometricPromptPayload): Promise<GatekeeperPromptResponse> =>
    ipcRenderer.invoke('gatekeeper:request-biometric', payload),
  requestAgentConsent: (
    payload: AgentConsentPromptPayload,
    caller?: CallerAttribution
  ): Promise<GatekeeperPromptResponse> =>
    ipcRenderer.invoke('gatekeeper:request-agent-consent', payload, caller),
});

contextBridge.exposeInMainWorld('security', {
  getPostureAudit: (): Promise<SecurityPostureReport> => ipcRenderer.invoke('security:posture-audit'),
  hardenGpgAgentTtl: (): Promise<HardenGpgAgentTtlResult> =>
    ipcRenderer.invoke('security:harden-gpg-agent-ttl'),
  enableVoidPinentry: (): Promise<{ ok: boolean; status: PinentryStatus; error?: string }> =>
    ipcRenderer.invoke('security:enable-pinentry-void'),
  setYubiKeyTouchPolicy: (req: SetYubiKeyTouchPolicyRequest): Promise<SetYubiKeyTouchPolicyResult> =>
    ipcRenderer.invoke('security:set-yubikey-touch', req),
  installTool: (toolId: InstallableToolId): Promise<ToolInstallResult> =>
    ipcRenderer.invoke('security:install-tool', toolId),
  getToolCatalog: (): Promise<ToolCatalogEntry[]> =>
    ipcRenderer.invoke('security:tool-catalog'),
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
  listSigningIdentities: (): Promise<{
    identities: Array<{
      id: string;
      label: string;
      algorithm: 'ed25519-ssh' | 'openpgp';
      fingerprint?: string;
      publicKeyOpenSsh?: string;
      hardwareBacked: boolean;
      source: string;
    }>;
    algorithms: SigningAlgorithmStatus[];
  }> => ipcRenderer.invoke('voidDrop:list-signing-identities'),
  signPayload: (request: {
    payloadBase64: string;
    algorithm: 'ed25519-ssh' | 'openpgp' | 'ml-dsa';
    identityId?: string;
  }): Promise<VoidDropSenderSignatureLayer> => ipcRenderer.invoke('voidDrop:sign', request),
  encryptForRecipient: (
    request: VoidDropEncryptRecipientRequest
  ): Promise<VoidDropEncryptRecipientResult> =>
    ipcRenderer.invoke('voidDrop:encrypt-recipient', request),
  signOpenPgp: (request: VoidDropSignOpenPgpRequest): Promise<DetachedSignature> =>
    ipcRenderer.invoke('voidDrop:sign-openpgp', request),
  preflightScan: (input: DropPreflightScanInput): Promise<DropPreflightResult> =>
    ipcRenderer.invoke('voidDrop:preflight-scan', input),
  preflightApplyRedaction: (scanId: string): Promise<DropPreflightRedactionResult> =>
    ipcRenderer.invoke('voidDrop:preflight-apply-redaction', scanId),
  preflightClear: (scanId: string): Promise<boolean> =>
    ipcRenderer.invoke('voidDrop:preflight-clear', scanId),
  onChanged: (callback: (drops: VoidDropRecord[]) => void) => {
    const listener = (_event: any, drops: VoidDropRecord[]) => callback(drops);
    ipcRenderer.on('void-drop:changed', listener);
    return () => {
      ipcRenderer.removeListener('void-drop:changed', listener);
    };
  },
});

contextBridge.exposeInMainWorld('audit', {
  query: (filter?: AuditQueryFilter): Promise<AuditLogEntry[]> =>
    filter !== undefined
      ? ipcRenderer.invoke('audit:query', filter)
      : ipcRenderer.invoke('audit:query'),
  verify: (): Promise<AuditChainVerificationResult> =>
    ipcRenderer.invoke('audit:verify'),
  export: (): Promise<{
    ok: boolean;
    canceled?: boolean;
    filePath?: string;
    entryCount?: number;
    verification?: AuditChainVerificationResult;
    exportedAt?: string;
    error?: string;
  }> => ipcRenderer.invoke('audit:export'),
  rotate: (): Promise<AuditRotationResult> =>
    ipcRenderer.invoke('audit:rotate'),
  getStats: (): Promise<AuditStats> =>
    ipcRenderer.invoke('audit:stats'),
});

contextBridge.exposeInMainWorld('broker', {
  getPolicy: (handle: string): Promise<CanonicalBrokerPolicy> =>
    ipcRenderer.invoke('broker:get-policy', handle),
  setPolicy: (
    handle: string,
    policy: Partial<BrokerPolicy | CanonicalBrokerPolicy>
  ): Promise<CanonicalBrokerPolicy> =>
    ipcRenderer.invoke('broker:set-policy', handle, policy),
  deletePolicy: (handle: string): Promise<boolean> =>
    ipcRenderer.invoke('broker:delete-policy', handle),
  listBrokerable: (): Promise<BrokerableEntryInfo[]> =>
    ipcRenderer.invoke('broker:list-brokerable'),
  listLeases: (): Promise<BrokerLease[]> =>
    ipcRenderer.invoke('broker:list-leases'),
  revokeLease: (leaseId: string): Promise<boolean> =>
    ipcRenderer.invoke('broker:revoke-lease', leaseId),
  revokeAllLeases: (): Promise<number> =>
    ipcRenderer.invoke('broker:revoke-all-leases'),
  httpRequest: (request: BrokerHttpRequestInput): Promise<BrokerHttpResponseResult> =>
    ipcRenderer.invoke('broker:http-request', request),
});

contextBridge.exposeInMainWorld('ai', {
  getStatus: (): Promise<AiStatusSnapshot> => ipcRenderer.invoke('ai:status'),
  getSecurityBriefing: (options?: { windowHours?: number }): Promise<SecurityBriefingSnapshot> =>
    options !== undefined
      ? ipcRenderer.invoke('ai:get-security-briefing', options)
      : ipcRenderer.invoke('ai:get-security-briefing'),
  listProviders: (): Promise<AiProviderSummary[]> => ipcRenderer.invoke('ai:list-providers'),
  getConfig: (): Promise<AiConfig> => ipcRenderer.invoke('ai:get-config'),
  updateConfig: (config: Partial<AiConfig>): Promise<AiConfig> =>
    ipcRenderer.invoke('ai:update-config', config),
  confirmCloudCapability: (capability: AiCapability): Promise<AiConfig> =>
    ipcRenderer.invoke('ai:confirm-cloud-capability', capability),
  revokeCloudCapability: (capability: AiCapability): Promise<AiConfig> =>
    ipcRenderer.invoke('ai:revoke-cloud-capability', capability),
  detectLocalRuntimes: (): Promise<DetectedLocalRuntime[]> =>
    ipcRenderer.invoke('ai:local-detect'),
  setCloudKey: (providerId: string, apiKey: string): Promise<{ configured: boolean }> =>
    ipcRenderer.invoke('ai:cloud-set-key', providerId, apiKey),
  hasCloudKey: (providerId: string): Promise<boolean> =>
    ipcRenderer.invoke('ai:cloud-has-key', providerId),
  clearCloudKey: (providerId: string): Promise<boolean> =>
    ipcRenderer.invoke('ai:cloud-clear-key', providerId),
  embed: (texts: string[], ctx: Omit<AiRequestContext, 'signal'>): Promise<number[][]> =>
    ipcRenderer.invoke('ai:embed', texts, ctx),
  completeStructured: <T = unknown>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: Omit<AiRequestContext, 'signal'>
  ): Promise<T> =>
    ipcRenderer.invoke('ai:complete-structured', systemPrompt, userPayload, schemaId, ctx),
  startStream: (
    systemPrompt: string,
    userPayload: string,
    ctx: Omit<AiRequestContext, 'signal'>
  ): Promise<{ streamId: string }> =>
    ipcRenderer.invoke('ai:stream-start', systemPrompt, userPayload, ctx),
  cancelStream: (streamId: string): Promise<boolean> =>
    ipcRenderer.invoke('ai:stream-cancel', streamId),
  onStreamEvent: (callback: (event: AiStreamEvent) => void) => {
    const listener = (_event: any, payload: AiStreamEvent) => callback(payload);
    ipcRenderer.on('ai:stream-event', listener);
    return () => {
      ipcRenderer.removeListener('ai:stream-event', listener);
    };
  },
  getMicroStatus: (modelId?: string): Promise<MicroModelStatus> =>
    modelId !== undefined
      ? ipcRenderer.invoke('ai:micro-status', modelId)
      : ipcRenderer.invoke('ai:micro-status'),
  downloadMicroModel: (modelId?: string): Promise<MicroModelStatus> =>
    modelId !== undefined
      ? ipcRenderer.invoke('ai:micro-download', modelId)
      : ipcRenderer.invoke('ai:micro-download'),
  cancelMicroDownload: (modelId?: string): Promise<boolean> =>
    modelId !== undefined
      ? ipcRenderer.invoke('ai:micro-cancel-download', modelId)
      : ipcRenderer.invoke('ai:micro-cancel-download'),
  importLocalMicroModel: (localPath?: string, modelId?: string): Promise<MicroModelStatus> =>
    ipcRenderer.invoke('ai:micro-import-local', localPath, modelId),
  removeMicroModel: (
    modelId?: string
  ): Promise<{ removed: boolean; status: MicroModelStatus }> =>
    modelId !== undefined
      ? ipcRenderer.invoke('ai:micro-remove', modelId)
      : ipcRenderer.invoke('ai:micro-remove'),
  onMicroProgress: (callback: (event: MicroModelProgressEvent) => void) => {
    const listener = (_event: any, payload: MicroModelProgressEvent) => callback(payload);
    ipcRenderer.on('ai:micro-progress', listener);
    return () => {
      ipcRenderer.removeListener('ai:micro-progress', listener);
    };
  },
  getIndexStatus: (vaultId?: string): Promise<SemanticIndexStatus> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('ai:index-status', vaultId)
      : ipcRenderer.invoke('ai:index-status'),
  searchIndex: (
    query: string,
    options?: { vaultId?: string; topK?: number }
  ): Promise<SemanticIndexSearchResult[]> =>
    options !== undefined
      ? ipcRenderer.invoke('ai:index-search', query, options)
      : ipcRenderer.invoke('ai:index-search', query),
  semanticSearch: (
    query: string,
    topK?: number,
    vaultId?: string
  ): Promise<SemanticIndexSearchResult[]> => {
    const options: { vaultId?: string; topK?: number } = {};
    if (topK !== undefined) options.topK = topK;
    if (vaultId !== undefined) options.vaultId = vaultId;
    return Object.keys(options).length > 0
      ? ipcRenderer.invoke('ai:index-search', query, options)
      : ipcRenderer.invoke('ai:index-search', query);
  },
  parseIntentCommand: (query: string): Promise<ParsedIntentCommand | null> =>
    ipcRenderer.invoke('ai:parse-intent-command', query),
  rebuildIndex: (vaultId?: string): Promise<SemanticIndexStatus> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('ai:index-rebuild', vaultId)
      : ipcRenderer.invoke('ai:index-rebuild'),
  onIndexProgress: (callback: (event: SemanticIndexProgressEvent) => void) => {
    const listener = (_event: any, payload: SemanticIndexProgressEvent) => callback(payload);
    ipcRenderer.on('ai:index-progress', listener);
    return () => {
      ipcRenderer.removeListener('ai:index-progress', listener);
    };
  },
  docQaOpenSession: (vaultId: string, entryIds: string[]): Promise<DocQaSessionSnapshot> =>
    ipcRenderer.invoke('ai:doc-qa-open-session', vaultId, entryIds),
  docQaSetEntries: (sessionId: string, entryIds: string[]): Promise<DocQaSessionSnapshot> =>
    ipcRenderer.invoke('ai:doc-qa-set-entries', sessionId, entryIds),
  docQaAskStream: (sessionId: string, question: string): Promise<{ streamId: string }> =>
    ipcRenderer.invoke('ai:doc-qa-ask-stream', sessionId, question),
  docQaCancelStream: (streamId: string): Promise<boolean> =>
    ipcRenderer.invoke('ai:doc-qa-cancel-stream', streamId),
  docQaCloseSession: (sessionId: string): Promise<boolean> =>
    ipcRenderer.invoke('ai:doc-qa-close-session', sessionId),
  taxonomyAnalyze: (
    vaultId?: string,
    options?: TaxonomyAnalyzeOptions
  ): Promise<TaxonomyPlan> =>
    options !== undefined
      ? ipcRenderer.invoke('ai:taxonomy-analyze', vaultId, options)
      : vaultId !== undefined
        ? ipcRenderer.invoke('ai:taxonomy-analyze', vaultId)
        : ipcRenderer.invoke('ai:taxonomy-analyze'),
  taxonomyApply: (
    vaultId: string,
    operations: TaxonomyOperation[]
  ): Promise<RefactorReceipt> => ipcRenderer.invoke('ai:taxonomy-apply', vaultId, operations),
  taxonomyRollback: (
    vaultId: string,
    refactorId: string
  ): Promise<RollbackRefactorResult> =>
    ipcRenderer.invoke('ai:taxonomy-rollback', vaultId, refactorId),
  taxonomyGetLastRefactor: (vaultId?: string): Promise<RefactorReceipt | null> =>
    vaultId !== undefined
      ? ipcRenderer.invoke('ai:taxonomy-last-refactor', vaultId)
      : ipcRenderer.invoke('ai:taxonomy-last-refactor'),
  ingestParse: (
    rawText: string,
    existingPaths?: string[],
    vaultId?: string
  ): Promise<IngestParseResult> =>
    ipcRenderer.invoke('ai:ingest-parse', rawText, existingPaths, vaultId),
  ingestApprove: (
    sessionId: string,
    editedDraft: IngestedEntryDraft,
    vaultId?: string
  ): Promise<IngestApproveResult> =>
    ipcRenderer.invoke('ai:ingest-approve', sessionId, editedDraft, vaultId),
  ingestCancel: (sessionId: string): Promise<boolean> =>
    ipcRenderer.invoke('ai:ingest-cancel', sessionId),
  draftBrokerPolicy: (input: DraftBrokerPolicyInput): Promise<DraftBrokerPolicyResult> =>
    ipcRenderer.invoke('ai:draft-broker-policy', input),
});

contextBridge.exposeInMainWorld('firewall', {
  getStatus: (): Promise<FirewallStatusSnapshot> => ipcRenderer.invoke('firewall:status'),
  getIntercept: (): Promise<FirewallInterceptView | null> =>
    ipcRenderer.invoke('firewall:get-intercept'),
  resolveIntercept: (
    sessionId: string,
    action: FirewallInterceptAction
  ): Promise<FirewallInterceptResolveResult> =>
    ipcRenderer.invoke('firewall:resolve-intercept', sessionId, action),
  listAllowlist: (): Promise<FirewallAllowlistRule[]> =>
    ipcRenderer.invoke('firewall:allowlist-list'),
  removeAllowlistRule: (ruleId: string): Promise<boolean> =>
    ipcRenderer.invoke('firewall:allowlist-remove', ruleId),
  clearAllowlist: (): Promise<number> => ipcRenderer.invoke('firewall:allowlist-clear'),
  onInterceptChanged: (callback: (intercept: FirewallInterceptView | null) => void) => {
    const listener = (_event: any, intercept: FirewallInterceptView | null) => callback(intercept);
    ipcRenderer.on('firewall:intercept-changed', listener);
    return () => {
      ipcRenderer.removeListener('firewall:intercept-changed', listener);
    };
  },
  getDestinationStatus: (): Promise<DestinationPermissionStatus> =>
    ipcRenderer.invoke('firewall:destination-status'),
  getContext: (): Promise<LocalContextSnapshot> => ipcRenderer.invoke('firewall:context'),
  reportOrigin: (
    report: BrowserOriginReport
  ): Promise<{ accepted: boolean; origin: NormalizedOriginSnapshot | null }> =>
    ipcRenderer.invoke('firewall:report-origin', report),
});

contextBridge.exposeInMainWorld('workflows', {
  emailMigration: (req: EmailMigrationIpcRequest): Promise<EmailMigrationPlan> =>
    ipcRenderer.invoke('workflows:email-migration', req),
  rotationCoach: (req?: RotationCoachIpcRequest): Promise<RotationCoachPlan> =>
    req !== undefined
      ? ipcRenderer.invoke('workflows:rotation-coach', req)
      : ipcRenderer.invoke('workflows:rotation-coach'),
  constraintPwgen: (req: ConstraintPwgenRequest): Promise<ConstraintPwgenResult> =>
    ipcRenderer.invoke('workflows:constraint-pwgen', req),
  askCryptoAdvisor: (req: CryptoAdvisorRequest): Promise<CryptoAdvisorResponse> =>
    ipcRenderer.invoke('workflows:crypto-advisor', req),
  runIncidentPanic: (req?: IncidentPanicRequest): Promise<IncidentPanicReport> =>
    req !== undefined
      ? ipcRenderer.invoke('workflows:incident-panic', req)
      : ipcRenderer.invoke('workflows:incident-panic'),
  selectRepoDirectory: (): Promise<string | null> =>
    ipcRenderer.invoke('workflows:select-repo-directory'),
  repoOnboardingScan: (dirPath: string): Promise<RepoOnboardingScanResult> =>
    ipcRenderer.invoke('workflows:repo-onboarding-scan', dirPath),
  repoOnboardingPreview: (
    input: RepoOnboardingPreviewInput
  ): Promise<RepoOnboardingPreviewResult> =>
    ipcRenderer.invoke('workflows:repo-onboarding-preview', input),
  repoOnboardingExecute: (
    plan: RepoOnboardingExecutePlan
  ): Promise<RepoOnboardingExecuteResult> =>
    ipcRenderer.invoke('workflows:repo-onboarding-execute', plan),
});

contextBridge.exposeInMainWorld('integrations', {
  getStatus: (): Promise<IntegrationsStatusSnapshot> =>
    ipcRenderer.invoke('integrations:get-status'),
  registerOriginHost: (
    extensionId?: string
  ): Promise<{ ok: boolean; status?: OriginBridgeRegistrationStatus; error?: string }> =>
    ipcRenderer.invoke('integrations:register-origin-host', extensionId),
  openExtensionFolder: (): Promise<{ ok: boolean; path: string; error?: string }> =>
    ipcRenderer.invoke('integrations:open-extension-folder'),
  testGatekeeper: (): Promise<{ ok: boolean; decision: string; leaseGranted: boolean }> =>
    ipcRenderer.invoke('integrations:test-gatekeeper'),
  installCli: (): Promise<{
    ok: boolean;
    status: VoidCliInstallStatus;
    message: string;
    error?: string;
  }> => ipcRenderer.invoke('integrations:install-cli'),
});
