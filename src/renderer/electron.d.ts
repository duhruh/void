import type { SecretData, MergeSecretPayload, MergeSecretResult } from '../main/gopass';
import type { AppConfig, VoidDropRecord } from '../main/config';
import type {
  VoidDropConsumeResult,
  VoidDropEncryptRecipientRequest,
  VoidDropEncryptRecipientResult,
  VoidDropSignOpenPgpRequest,
} from '../main/voidDropStore';
import type { VoidDropSenderSignatureLayer } from '../main/voidDropEnvelope';
import type { SigningAlgorithmStatus } from '../main/crypto/signingProvider';
import type { PinentryRequest, PinentryResponse } from '../main/pinentryServer';
import type { PinentryStatus } from '../main/pinentryInstaller';
import type { TotpCodeResult, TotpConfig, TotpEncoder } from '../main/totp';
import type { DecodedMigrationBatch, EncodedMigrationResult } from '../main/googleAuthMigration';
import type {
  AgentConsentPromptPayload,
  BiometricPromptPayload,
  CallerAttribution,
  GatekeeperPromptRequest,
  GatekeeperPromptResponse,
} from '../main/gatekeeper/types';
import type { SecurityPostureReport } from '../main/securityPosture';
import type {
  HardenGpgAgentTtlResult,
  SetYubiKeyTouchPolicyRequest,
  SetYubiKeyTouchPolicyResult,
} from '../main/securityActions';
import type {
  InstallableToolId,
  ToolCatalogEntry,
  ToolInstallResult,
} from '../main/toolInstaller';
import type { UpdateStatus } from '../main/updater';
import type { FileTokenInfo } from '../main/fileTokenStore';
import type { QuickCreateDraft, DashboardAction } from './utils/quickCreate';
import type { ParsedIntentCommand } from '../main/core/ai/intentCommandParser';
import type { SecretField } from '../main/clipboardSecurity';
import type {
  AuditChainVerificationResult,
  AuditLogEntry,
  AuditQueryFilter,
  AuditRotationResult,
  AuditStats,
} from '../main/gatekeeper/auditLog';
import type {
  BrokerableEntryInfo,
  BrokerHttpRequestInput,
  BrokerHttpResponseResult,
  BrokerLease,
  CanonicalBrokerPolicy,
} from '../main/broker/types';
import type {
  AiCapability,
  AiConfig,
  AiProviderSummary,
  AiRequestContext,
  AiStatusSnapshot,
  AiStreamEvent,
  IngestedEntryDraft,
} from '../main/core/ai/types';
import type {
  RefactorReceipt,
  RollbackRefactorResult,
  TaxonomyAnalyzeOptions,
  TaxonomyOperation,
  TaxonomyPlan,
} from '../main/core/ai/taxonomyService';
import type { IngestApproveResult, IngestParseResult } from '../main/core/ai/ingestionService';
import type { SecurityBriefingSnapshot } from '../main/core/ai/briefingService';
import type {
  DraftBrokerPolicyInput,
  DraftBrokerPolicyResult,
} from '../main/core/ai/policyCopilot';
import type { FirewallStatusSnapshot } from '../main/firewall/types';
import type { FirewallAllowlistRule } from '../main/firewall/allowlistStore';
import type {
  FirewallInterceptAction,
  FirewallInterceptResolveResult,
  FirewallInterceptView,
} from '../main/firewall/interceptController';
import type {
  DropPreflightRedactionResult,
  DropPreflightResult,
  DropPreflightScanInput,
} from '../main/firewall/dropPreflightScanner';
import type { DestinationPermissionStatus } from '../main/firewall/targetInspector';
import type { LocalContextSnapshot } from '../main/firewall/contextAwareness';
import type { BrowserOriginReport, NormalizedOriginSnapshot } from '../main/firewall/originBridge';
import type {
  IntegrationsStatusSnapshot,
  OriginBridgeRegistrationStatus,
  VoidCliInstallStatus,
} from '../main/integrationsService';
import type {
  RepoOnboardingExecutePlan,
  RepoOnboardingExecuteResult,
  RepoOnboardingPreviewInput,
  RepoOnboardingPreviewResult,
  RepoOnboardingScanResult,
} from '../main/workflows/repoOnboarding';
import type { DetectedLocalRuntime } from '../main/core/ai/localRuntimeProvider';
import type {
  SemanticIndexProgressEvent,
  SemanticIndexSearchResult,
  SemanticIndexStatus,
} from '../main/core/ai/semanticIndexManager';
import type { DocQaSessionSnapshot } from '../main/core/ai/docQaService';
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
} from '../main/workflows';
import type {
  MicroModelProgressEvent,
  MicroModelStatus,
} from '../main/core/ai/modelDownloader';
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
} from '../main/core/types';

declare global {
  interface Window {
    gopass: {
      listSecrets(): Promise<string[]>;
      showSecret(path: string): Promise<SecretData>;
      insertSecret(
        path: string,
        password: string,
        metadata: Record<string, string>,
        rawBody: string,
        totpUri?: string
      ): Promise<void>;
      quickCreateSecret(
        path: string,
        password: string,
        metadata: Record<string, string>,
        rawBody: string
      ): Promise<void>;
      deleteSecret(path: string): Promise<void>;
      moveSecret?(fromPath: string, toPath: string, force?: boolean): Promise<void>;
      moveSecrets?(moves: MoveOperation[], force?: boolean): Promise<MoveBatchResult>;
      mergeSecrets?(payload: MergeSecretPayload): Promise<MergeSecretResult>;
      syncSecrets(): Promise<void>;
      pwgen(argsStr: string): Promise<string>;
      listMounts(): Promise<Array<{ alias: string; path: string; isRoot: boolean }>>;
      addMount(alias: string, path: string): Promise<void>;
      removeMount(alias: string): Promise<void>;
      readBinarySecret(secretPath: string): Promise<string>;
      importBinarySecret(secretPath: string, localPath: string): Promise<void>;
      exportBinarySecret(secretPath: string, filename: string): Promise<void>;
      getVersion(): Promise<string>;
      getReleaseNotes?(version?: string): Promise<ReleaseNotesInfo>;
      checkForUpdates(): Promise<{ updateAvailable: boolean; version?: string; status?: UpdateStatus; error?: string }>;
      getUpdateStatus?(): Promise<UpdateStatus>;
      downloadUpdate?(): Promise<UpdateStatus>;
      applyUpdate?(): Promise<void>;
      installUpdate(url?: string): Promise<void>;
      previewUpdateSplash?(): Promise<void>;
      onUpdateStatus?(callback: (status: UpdateStatus) => void): () => void;
      onUpdateProgress(callback: (progress: number) => void): () => void;
      onSecretsChanged?(callback: (secretPath: string) => void): () => void;
    };
    config: {
      loadConfig(): Promise<AppConfig>;
      saveConfig(config: AppConfig): Promise<void>;
      onConfigChanged(callback: (config: AppConfig) => void): () => void;
    };
    windowControl: {
      showQuickAccess?(): Promise<void>;
      hideQuickAccess(): Promise<void>;
      openQuickCreate(draft?: QuickCreateDraft): Promise<void>;
      hideQuickCreate(): Promise<void>;
      resizeQuickCreate?(height: number): Promise<void>;
      getQuickCreateDraft(): Promise<QuickCreateDraft | null>;
      openDashboard(action?: DashboardAction): Promise<void>;
      minimize(): Promise<void>;
      maximize(): Promise<void>;
      close(reallyQuit?: boolean): Promise<void>;
      hidePwgen(): Promise<void>;
      selectDirectory(): Promise<string | null>;
      openExternal(url: string): Promise<boolean>;
      getPathForFile?(file: File): string;
      onShowQuickAccess(callback: () => void): () => void;
      onShowQuickCreate(callback: (draft: QuickCreateDraft) => void): () => void;
      onDashboardAction(callback: (action: DashboardAction) => void): () => void;
      onShowPwgen(callback: () => void): () => void;
      onSystemResume?(callback: () => void): () => void;
      onPurgeVolatileState?(callback: () => void): () => void;
    };
    vault?: {
      copyField(secretPath: string, field: SecretField, vaultId?: string): Promise<{ ok: boolean; copied: boolean }>;
      listVaults?(): Promise<VaultDescriptor[]>;
      listEntries?(vaultId?: string): Promise<VaultEntrySummary[]>;
      getEntry?(vaultId: string, id: string): Promise<VaultEntry>;
      cancelPendingGet?(): Promise<boolean>;
      putEntry?(vaultId: string, entry: VaultEntry): Promise<void>;
      deleteEntry?(vaultId: string, id: string): Promise<void>;
      moveEntry?(vaultId: string, fromId: string, toPath: string, force?: boolean): Promise<void>;
      moveEntries?(
        vaultId: string,
        moves: MoveOperation[],
        force?: boolean
      ): Promise<MoveBatchResult>;
      sync?(vaultId?: string): Promise<void>;
      getRecipients?(vaultId: string): Promise<RecipientInfo[]>;
      readBinary?(vaultId: string, id: string): Promise<string>;
      writeBinary?(vaultId: string, id: string, fileToken: string): Promise<void>;
      exportBinary?(vaultId: string, id: string, filename: string): Promise<void>;
      setIdentityFile?(vaultId: string, fileToken: string): Promise<VaultDescriptor>;
      pwgen?(argsStr: string): Promise<string>;
      getVcsCapabilities?(): Promise<VcsCapabilities>;
      getDefaultVaultPath?(alias?: string): Promise<{ path: string }>;
      ensureSshKey?(req: {
        keyId: string;
        label?: string;
        forceRegenerate?: boolean;
      }): Promise<SshKeyInfo>;
      getGhCliStatus?(): Promise<GhCliStatus>;
      addGitHubDeployKey?(req: {
        remoteUrl: string;
        publicKeyPath: string;
        title?: string;
      }): Promise<AddGitHubDeployKeyResult>;
      getRemote?(vaultId: string): Promise<VaultRemoteInfo>;
      setRemote?(options: SetVaultRemoteOptions): Promise<SetVaultRemoteResult>;
      getReadmeStatus?(vaultId: string): Promise<VaultReadmeStatus>;
      previewReadme?(options: PreviewVaultReadmeOptions): Promise<VaultReadmeStatus>;
      writeReadme?(options: WriteVaultReadmeOptions): Promise<WriteVaultReadmeResult>;
      testRemote?(options: TestRemoteOptions): Promise<TestRemoteResult>;
      cloneVault?(options: CloneVaultOptions): Promise<CloneVaultResult>;
      createVault?(options: CreateVaultOptions): Promise<VaultDescriptor>;
      mountVault?(options: MountVaultOptions): Promise<VaultDescriptor>;
      unmountVault?(vaultId: string): Promise<boolean>;
      setDefaultVault?(vaultId: string): Promise<void>;
      listIdentities?(): Promise<IdentityInventory>;
      addRecipient?(vaultId: string, recipient: string): Promise<RecipientInfo[]>;
      removeRecipient?(vaultId: string, recipientId: string): Promise<RecipientInfo[]>;
      rotateRecipients?(vaultId: string): Promise<RotateRecipientsResult>;
      generateAgePqKey?(req: GenerateAgePqKeyRequest): Promise<GenerateAgePqKeyResult>;
      inspectIdentityToken?(token: string): Promise<IdentityFileInspectionResult>;
      runMigrationPreflight?(req: MigrationPreflightIpcRequest): Promise<MigrationPreflightSummary>;
      runMigration?(req: MigrationRunIpcRequest): Promise<MigrationRunIpcResponse>;
      retryFailedMigrationEntries?(
        req: MigrationRetryFailedIpcRequest
      ): Promise<MigrationRunIpcResponse>;
      finalizePartialMigration?(
        req: MigrationSessionIpcRequest
      ): Promise<MigrationFinalizePartialIpcResponse>;
      discardMigrationSession?(req?: MigrationSessionIpcRequest): Promise<boolean>;
      cancelMigration?(): Promise<boolean>;
      restoreMigrationYubiKeyTouch?(req?: {
        adminPin?: string;
      }): Promise<{ ok: boolean; policy?: string; error?: string }>;
      onMigrationProgress?(callback: (progress: MigrationProgress) => void): () => void;
      listYubiKeySlots?(): Promise<YubiKeyListResult>;
      useExistingYubiKeySlot?(req: YubiKeyUseExistingRequest): Promise<YubiKeyUseExistingResult>;
      startYubiKeyProvision?(req?: YubiKeyProvisionStartRequest): Promise<{ ok: boolean; error?: string }>;
      respondYubiKeyProvision?(value: string): Promise<boolean>;
      cancelYubiKeyProvision?(): Promise<boolean>;
      onYubiKeyProvisionEvent?(callback: (event: YubiKeyProvisionEvent) => void): () => void;
      launchYubiKeyTerminalFallback?(req?: YubiKeyProvisionStartRequest): Promise<{ ok: boolean; command: string; error?: string }>;
      testUnlock?(vaultId: string): Promise<VaultTestUnlockResult>;
      getPendingPolicyEscalations?(vaultId: string): Promise<PolicyEscalationSummary[]>;
      approvePolicyEscalation?(vaultId: string, uuid: string): Promise<void>;
      rejectPolicyEscalation?(vaultId: string, uuid: string): Promise<void>;
    };
    clipboard: {
      writeText(text: string, isPassword?: boolean): Promise<void>;
    };
    gpg: {
      check(): Promise<{ available: boolean; version?: string; secretKeyCount: number; publicKeyCount: number; error?: string }>;
      listKeys(): Promise<Array<{ keyId: string; uid: string }>>;
      sign(payload: string): Promise<string>;
      signDetached(payloadBase64: string): Promise<string>;
      encrypt(payloadBase64: string, recipientKeyId: string): Promise<string>;
    };
    fileTokens: {
      selectFile(): Promise<FileTokenInfo | null>;
      readBase64(token: string): Promise<string>;
      release(token: string): Promise<void>;
    };
    pinentry: {
      onPrompt(callback: (req: PinentryRequest) => void): () => void;
      getActivePrompt(): Promise<PinentryRequest | null>;
      resize?(height: number): Promise<void>;
      respond(response: PinentryResponse): Promise<void>;
      getStatus(): Promise<PinentryStatus>;
      testPrompt(): Promise<{ ok: boolean; error?: string }>;
    };
    totp: {
      parse(input: string, defaults?: { issuer?: string; account?: string }): Promise<TotpConfig>;
      buildUri(config: TotpConfig): Promise<string>;
      generate(uriOrConfig: TotpConfig | string): Promise<TotpCodeResult>;
      generateQr(text: string): Promise<string>;
      decodeMigration(uri: string): Promise<DecodedMigrationBatch>;
      encodeMigration(uris: string[]): Promise<EncodedMigrationResult>;
      decodeQrImage?(imageBase64: string): Promise<string | null>;
      decodeQrRgba?(data: Uint8Array, width: number, height: number): Promise<string | null>;
      copyCodeForSecret(
        secretPath: string,
        vaultId?: string
      ): Promise<{ copied: boolean; code?: string; remainingSeconds?: number; period?: number; reason?: string }>;
      previewCodeForSecret?(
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
      }>;
    };
    gatekeeper?: {
      onPrompt(callback: (req: GatekeeperPromptRequest) => void): () => void;
      onDismiss(callback: (payload: { id?: string }) => void): () => void;
      getActivePrompt(): Promise<GatekeeperPromptRequest | null>;
      resize?(height: number): Promise<void>;
      respond(response: GatekeeperPromptResponse): Promise<void>;
      hideHint?(): Promise<void>;
      getStatus(): Promise<PinentryStatus>;
      testPrompt(): Promise<{ ok: boolean; error?: string }>;
      requestBiometric(payload: BiometricPromptPayload): Promise<GatekeeperPromptResponse>;
      requestAgentConsent(
        payload: AgentConsentPromptPayload,
        caller?: CallerAttribution
      ): Promise<GatekeeperPromptResponse>;
    };
    security?: {
      getPostureAudit(): Promise<SecurityPostureReport>;
      hardenGpgAgentTtl?(): Promise<HardenGpgAgentTtlResult>;
      enableVoidPinentry?(): Promise<{ ok: boolean; status: PinentryStatus; error?: string }>;
      setYubiKeyTouchPolicy?(req: SetYubiKeyTouchPolicyRequest): Promise<SetYubiKeyTouchPolicyResult>;
      installTool?(toolId: InstallableToolId): Promise<ToolInstallResult>;
      getToolCatalog?(): Promise<ToolCatalogEntry[]>;
    };
    voidDrop?: {
      list(): Promise<VoidDropRecord[]>;
      upsert(record: VoidDropRecord, fileBytesBase64?: string): Promise<VoidDropRecord>;
      update(sessionId: string, patch: Partial<VoidDropRecord>): Promise<VoidDropRecord | null>;
      consume(sessionId: string): Promise<VoidDropConsumeResult | null>;
      remove(sessionId: string): Promise<boolean>;
      clear(): Promise<number>;
      getFileBytesBase64?(sessionId: string): Promise<string | null>;
      listSigningIdentities?(): Promise<{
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
      }>;
      signPayload?(request: {
        payloadBase64: string;
        algorithm: 'ed25519-ssh' | 'openpgp' | 'ml-dsa';
        identityId?: string;
      }): Promise<VoidDropSenderSignatureLayer>;
      encryptForRecipient?(
        request: VoidDropEncryptRecipientRequest
      ): Promise<VoidDropEncryptRecipientResult>;
      signOpenPgp?(request: VoidDropSignOpenPgpRequest): Promise<DetachedSignature>;
      preflightScan?(input: DropPreflightScanInput): Promise<DropPreflightResult>;
      preflightApplyRedaction?(scanId: string): Promise<DropPreflightRedactionResult>;
      preflightClear?(scanId: string): Promise<boolean>;
      onChanged(callback: (drops: VoidDropRecord[]) => void): () => void;
    };
    audit?: {
      query(filter?: AuditQueryFilter): Promise<AuditLogEntry[]>;
      verify(): Promise<AuditChainVerificationResult>;
      export(): Promise<{
        ok: boolean;
        canceled?: boolean;
        filePath?: string;
        entryCount?: number;
        verification?: AuditChainVerificationResult;
        exportedAt?: string;
        error?: string;
      }>;
      rotate(): Promise<AuditRotationResult>;
      getStats(): Promise<AuditStats>;
    };
    broker?: {
      getPolicy(handle: string): Promise<CanonicalBrokerPolicy>;
      setPolicy(
        handle: string,
        policy: Partial<BrokerPolicy | CanonicalBrokerPolicy>
      ): Promise<CanonicalBrokerPolicy>;
      deletePolicy(handle: string): Promise<boolean>;
      listBrokerable(): Promise<BrokerableEntryInfo[]>;
      listLeases(): Promise<BrokerLease[]>;
      revokeLease(leaseId: string): Promise<boolean>;
      revokeAllLeases(): Promise<number>;
      httpRequest(request: BrokerHttpRequestInput): Promise<BrokerHttpResponseResult>;
    };
    ai?: {
      getStatus(): Promise<AiStatusSnapshot>;
      getSecurityBriefing?(options?: { windowHours?: number }): Promise<SecurityBriefingSnapshot>;
      listProviders(): Promise<AiProviderSummary[]>;
      getConfig(): Promise<AiConfig>;
      updateConfig(config: Partial<AiConfig>): Promise<AiConfig>;
      confirmCloudCapability(capability: AiCapability): Promise<AiConfig>;
      revokeCloudCapability(capability: AiCapability): Promise<AiConfig>;
      detectLocalRuntimes(): Promise<DetectedLocalRuntime[]>;
      setCloudKey(providerId: string, apiKey: string): Promise<{ configured: boolean }>;
      hasCloudKey(providerId: string): Promise<boolean>;
      clearCloudKey(providerId: string): Promise<boolean>;
      embed(texts: string[], ctx: Omit<AiRequestContext, 'signal'>): Promise<number[][]>;
      completeStructured<T = unknown>(
        systemPrompt: string,
        userPayload: string,
        schemaId: string,
        ctx: Omit<AiRequestContext, 'signal'>
      ): Promise<T>;
      startStream(
        systemPrompt: string,
        userPayload: string,
        ctx: Omit<AiRequestContext, 'signal'>
      ): Promise<{ streamId: string }>;
      cancelStream(streamId: string): Promise<boolean>;
      onStreamEvent(callback: (event: AiStreamEvent) => void): () => void;
      getMicroStatus?(modelId?: string): Promise<MicroModelStatus>;
      downloadMicroModel?(modelId?: string): Promise<MicroModelStatus>;
      cancelMicroDownload?(modelId?: string): Promise<boolean>;
      importLocalMicroModel?(localPath?: string, modelId?: string): Promise<MicroModelStatus>;
      removeMicroModel?(
        modelId?: string
      ): Promise<{ removed: boolean; status: MicroModelStatus }>;
      onMicroProgress?(callback: (event: MicroModelProgressEvent) => void): () => void;
      getIndexStatus?(vaultId?: string): Promise<SemanticIndexStatus>;
      searchIndex?(
        query: string,
        options?: { vaultId?: string; topK?: number }
      ): Promise<SemanticIndexSearchResult[]>;
      semanticSearch?(
        query: string,
        topK?: number,
        vaultId?: string
      ): Promise<SemanticIndexSearchResult[]>;
      parseIntentCommand?(query: string): Promise<ParsedIntentCommand | null>;
      rebuildIndex?(vaultId?: string): Promise<SemanticIndexStatus>;
      onIndexProgress?(callback: (event: SemanticIndexProgressEvent) => void): () => void;
      docQaOpenSession?(vaultId: string, entryIds: string[]): Promise<DocQaSessionSnapshot>;
      docQaSetEntries?(sessionId: string, entryIds: string[]): Promise<DocQaSessionSnapshot>;
      docQaAskStream?(sessionId: string, question: string): Promise<{ streamId: string }>;
      docQaCancelStream?(streamId: string): Promise<boolean>;
      docQaCloseSession?(sessionId: string): Promise<boolean>;
      taxonomyAnalyze?(vaultId?: string, options?: TaxonomyAnalyzeOptions): Promise<TaxonomyPlan>;
      taxonomyApply?(vaultId: string, operations: TaxonomyOperation[]): Promise<RefactorReceipt>;
      taxonomyRollback?(vaultId: string, refactorId: string): Promise<RollbackRefactorResult>;
      taxonomyGetLastRefactor?(vaultId?: string): Promise<RefactorReceipt | null>;
      ingestParse?(
        rawText: string,
        existingPaths?: string[],
        vaultId?: string
      ): Promise<IngestParseResult>;
      ingestApprove?(
        sessionId: string,
        editedDraft: IngestedEntryDraft,
        vaultId?: string
      ): Promise<IngestApproveResult>;
      ingestCancel?(sessionId: string): Promise<boolean>;
      draftBrokerPolicy?(input: DraftBrokerPolicyInput): Promise<DraftBrokerPolicyResult>;
    };
    firewall?: {
      getStatus(): Promise<FirewallStatusSnapshot>;
      getIntercept?(): Promise<FirewallInterceptView | null>;
      resolveIntercept?(
        sessionId: string,
        action: FirewallInterceptAction
      ): Promise<FirewallInterceptResolveResult>;
      listAllowlist?(): Promise<FirewallAllowlistRule[]>;
      removeAllowlistRule?(ruleId: string): Promise<boolean>;
      clearAllowlist?(): Promise<number>;
      onInterceptChanged?(callback: (intercept: FirewallInterceptView | null) => void): () => void;
      getDestinationStatus(): Promise<DestinationPermissionStatus>;
      getContext(): Promise<LocalContextSnapshot>;
      reportOrigin(
        report: BrowserOriginReport
      ): Promise<{ accepted: boolean; origin: NormalizedOriginSnapshot | null }>;
    };
    workflows?: {
      emailMigration(req: EmailMigrationIpcRequest): Promise<EmailMigrationPlan>;
      rotationCoach(req?: RotationCoachIpcRequest): Promise<RotationCoachPlan>;
      constraintPwgen(req: ConstraintPwgenRequest): Promise<ConstraintPwgenResult>;
      askCryptoAdvisor(req: CryptoAdvisorRequest): Promise<CryptoAdvisorResponse>;
      runIncidentPanic(req?: IncidentPanicRequest): Promise<IncidentPanicReport>;
      selectRepoDirectory(): Promise<string | null>;
      repoOnboardingScan(dirPath: string): Promise<RepoOnboardingScanResult>;
      repoOnboardingPreview(input: RepoOnboardingPreviewInput): Promise<RepoOnboardingPreviewResult>;
      repoOnboardingExecute(plan: RepoOnboardingExecutePlan): Promise<RepoOnboardingExecuteResult>;
    };
    integrations?: {
      getStatus(): Promise<IntegrationsStatusSnapshot>;
      registerOriginHost(
        extensionId?: string
      ): Promise<{ ok: boolean; status?: OriginBridgeRegistrationStatus; error?: string }>;
      openExtensionFolder(): Promise<{ ok: boolean; path: string; error?: string }>;
      testGatekeeper(): Promise<{ ok: boolean; decision: string; leaseGranted: boolean }>;
      installCli?(): Promise<{
        ok: boolean;
        status: VoidCliInstallStatus;
        message: string;
        error?: string;
      }>;
    };
  }
}
export {};
