import { app, BrowserWindow, globalShortcut, ipcMain, Tray, Menu, nativeImage, net, nativeTheme, clipboard, dialog, screen, powerMonitor, session, shell, safeStorage, systemPreferences } from 'electron';
import { execFile } from 'child_process';
import { createHash, randomBytes, randomUUID } from 'crypto';
import * as fsPromises from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';
import {
  attachWindowNavigationGuards,
  installCspHeaderHandler,
  parseSafeExternalUrl,
} from './securityCsp';
import {
  initVelopackApp,
  resolveStableExePath,
  shouldShowDashboardOnStartup,
  wasLaunchedAfterVelopackUpdate,
  VoidUpdater,
  UpdateStatus,
} from './updater';

// Must run before any other Electron startup logic so Velopack can intercept install/update hooks.
initVelopackApp();

import {
  loadConfig,
  saveConfig,
  sanitizeVoidDropsForDisk,
  migrateLegacyGopassConfig,
  AppConfig,
  VoidDropRecord,
} from './config';
import { FileTokenStore } from './fileTokenStore';
import {
  VoidDropRamStore,
  zeroizeBuffer,
  type VoidDropEncryptRecipientRequest,
  type VoidDropEncryptRecipientResult,
  type VoidDropSignOpenPgpRequest,
} from './voidDropStore';
import type { QuickCreateDraft, DashboardAction } from '../renderer/utils/quickCreate';
import { GatekeeperServer } from './gatekeeper/gatekeeperServer';
import {
  HardwareTouchHintController,
  isHardwareTouchPolicyActive,
} from './gatekeeper/hardwareTouchController';
import { getGatekeeperEndpointPath } from './gatekeeper/ipcTransport';
import type { PinentryRequest, PinentryResponse } from './pinentryServer';
import {
  reconcilePinentry,
  getPinentryStatus,
  testPinentry,
  getBundledGatekeeperIpcPath,
  cleanupLegacyPinentryRuntimeFile,
} from './pinentryInstaller';
import { AgePluginGatekeeperBridge } from './gatekeeper/agePluginBridge';
import {
  BiometricGatekeeperBridge,
  createElectronBiometricProvider,
} from './gatekeeper/biometricBridge';
import type {
  AgentConsentPromptPayload,
  BiometricPromptPayload,
  CallerAttribution,
  GatekeeperPromptRequest,
  GatekeeperPromptResponse,
} from './gatekeeper/types';
import {
  buildMcpSnippets,
  checkOriginBridgeHostRegistered,
  checkVoidCliInPath,
  installVoidCliToPath,
  registerOriginBridgeNativeHost,
  resolveIntegrationPaths,
  type IntegrationsStatusSnapshot,
  type OriginBridgeRegistrationStatus,
  type VoidCliInstallStatus,
} from './integrationsService';
import {
  probeYubiKeyTouchPolicies,
  runSecurityPostureAudit,
  type YubiKeyTouchPolicy,
} from './securityPosture';
import {
  hardenGpgAgentTtl,
  setYubiKeyTouchPolicy,
  type SetYubiKeyTouchPolicyRequest,
} from './securityActions';
import {
  ensureManagedBinOnPath,
  getToolCatalog,
  installTool,
  isInstallableToolId,
  refreshProcessPath,
} from './toolInstaller';
import {
  listSecrets,
  showSecret,
  insertSecret,
  deleteSecret,
  mergeSecrets,
  type MergeSecretPayload,
  moveSecret,
  moveSecrets,
  type MoveOperation,
  syncSecrets,
  getGopassPath,
  setGopassPath,
  executeGopassBinary,
  listMounts,
  addMount,
  removeMount
} from './gopass';
import { ClipboardSecurityManager, extractSecretField, SecretField } from './clipboardSecurity';
import QRCode from 'qrcode';
import {
  TotpConfig,
  buildTotpUri,
  extractTotpFromSecret,
  formatTotpCode,
  generateTotpCode,
  parseTotpInput,
} from './totp';
import {
  decodeGoogleAuthMigrationUri,
  encodeGoogleAuthMigrationUris,
} from './googleAuthMigration';
import {
  decodeQrFromImageBuffer,
  decodeQrFromRgba,
} from './qrDecoder';
import { VaultRegistry } from './core/vaultRegistry';
import {
  AuditLog,
  DEFAULT_AUDIT_LOG_FILENAME,
  VALID_AUDIT_EVENT_TYPES,
  type AuditDecision,
  type AuditEventType,
  type AuditLogInput,
  type AuditQueryFilter,
} from './gatekeeper/auditLog';
import { formatOpaqueHandle, parseOpaqueHandle } from './broker/handles';
import { LeaseManager } from './broker/leaseManager';
import { buildCallerFingerprint, isHostAllowed } from './broker/policy';
import {
  BROKER_POLICIES_FILENAME,
  BrokerPolicyStore,
  type BrokerableCandidateEntry,
} from './broker/policyStore';
import { createIpcBrokerRouter } from './broker/ipcBrokerRouter';
import {
  executeBrokeredSubprocess,
  type BrokerSubprocessDeps,
} from './broker/subprocessRunner';
import { SecretScrubber } from './broker/scrubber';
import type {
  BrokerableEntryInfo,
  BrokerHttpRequestInput,
  CanonicalBrokerPolicy,
} from './broker/types';
import { PolicyViolationError } from './core/errors';
import {
  executeRepoOnboarding,
  previewRepoOnboarding,
  scanRepoForOnboarding,
  type RepoOnboardingExecutePlan,
  type RepoOnboardingPreviewInput,
} from './workflows/repoOnboarding';
import {
  AI_INDEX_FILENAME,
  AiOrchestrator,
  AiSecurityError,
  BriefingService,
  DocQaService,
  EmbeddedMicroProvider,
  IngestionService,
  ModelDownloader,
  PolicyCopilotService,
  SemanticIndexManager,
  TaxonomyService,
  buildNonSecretEmbeddingText,
  getDefaultMicroModel,
  getDefaultModelsDir,
  getMicroModelById,
  parseIntentCommand,
  type AiCapability,
  type AiConfig,
  type AiRequestContext,
  type AiStreamEvent,
  type DraftBrokerPolicyInput,
  type DraftBrokerPolicyResult,
  type IngestApproveResult,
  type IngestParseResult,
  type IngestedEntryDraft,
  type MicroModelProgressEvent,
  type NonSecretIndexEntry,
  type ParsedIntentCommand,
  type RefactorReceipt,
  type RollbackRefactorResult,
  type SemanticIndexProgressEvent,
  type SemanticIndexSearchResult,
  type SemanticIndexStatus,
  type TaxonomyAnalyzeOptions,
  type TaxonomyOperation,
  type TaxonomyPlan,
} from './core/ai';
import {
  CloudKeyStore,
  DEFAULT_CLOUD_KEYS_FILENAME,
} from './core/ai/cloudKeyStore';
import { CloudMetadataOnlyProvider } from './core/ai/cloudMetadataOnlyProvider';
import {
  LocalRuntimeProvider,
  detectLocalRuntimes,
} from './core/ai/localRuntimeProvider';
import { PasteGuard } from './firewall';
import {
  FIREWALL_ALLOWLIST_FILENAME,
  FirewallAllowlistStore,
} from './firewall/allowlistStore';
import {
  FirewallInterceptController,
  VALID_FIREWALL_INTERCEPT_ACTIONS,
  type FirewallInterceptAction,
  type FirewallInterceptView,
} from './firewall/interceptController';
import {
  DropPreflightScanner,
  type DropPreflightScanInput,
} from './firewall/dropPreflightScanner';
import { OriginBridge, type BrowserOriginReport } from './firewall/originBridge';
import { TargetInspector } from './firewall/targetInspector';
import { ClipboardWatcher } from './firewall/clipboardWatcher';
import { ContextAwareness } from './firewall/contextAwareness';
import { sanitizeAiConfig } from './config';
import { generatePasswordFromArgs } from './core/pwgen';
import {
  askCryptoAdvisor,
  buildEmailMigrationPlan,
  buildRotationCoachPlan,
  generateConstraintPassword,
  runIncidentPanic,
  type ConstraintPwgenRequest,
  type CryptoAdvisorRequest,
  type EmailMigrationEntryInput,
  type EmailMigrationIpcRequest,
  type IncidentEntryInput,
  type IncidentPanicRequest,
  type RotationCoachEntryInput,
  type RotationCoachIpcRequest,
} from './workflows';
import { GopassBackend } from './backends/gopassBackend';
import { AgeGitBackend, AGE_RECIPIENTS_FILENAME } from './backends/ageGitBackend';
import {
  VoidNativeBackend,
  VOID_NATIVE_FORMAT,
  VOID_NATIVE_VERSION,
  DEFAULT_CRYPTO_SUITE,
} from './backends/voidNativeBackend';
import { AgeCryptoProvider, parseAgeRecipient } from './crypto/ageCryptoProvider';
import {
  detectAgePlugins,
  YUBIKEY_PQ_CAVEAT,
  type AgePluginInfo,
  type AgePromptHandler,
  type AgePromptRequest,
} from './crypto/agePlugins';
import {
  formatOfflineRecoveryKit,
  formatPrimaryKeyFile,
  generateAgePqKeypair,
  inspectIdentityFile,
  writeKeyFileAtomic,
} from './crypto/ageKeygen';
import {
  exportYubiKeyIdentityStub,
  launchYubiKeyTerminalFallback,
  listYubiKeyAgeSlots,
  YubiKeyProvisionSession,
} from './crypto/yubikeyProvisioner';
import { OpenPgpCryptoProvider } from './crypto/openpgpCryptoProvider';
import { OpenPgpSigningProvider } from './crypto/openpgpSigningProvider';
import { Ed25519SigningProvider } from './crypto/ed25519SigningProvider';
import {
  SigningProviderRegistry,
  type SigningAlgorithmStatus,
} from './crypto/signingProvider';
import type { VoidDropSenderSignatureLayer } from './voidDropEnvelope';
import {
  createVcsSyncAdapter,
  detectVcsAdapter,
  GitSyncAdapter,
  isJjInstalled,
  JjSyncAdapter,
} from './sync/vcsSyncAdapter';
import {
  addGitHubDeployKeyViaGh,
  checkGhCliStatus,
  deriveAliasFromRemoteUrl,
  ensureVaultSshKey,
  parseGitHubRemote,
  validateRemoteUrl,
} from './sync/sshKeyManager';
import {
  computeAggregateDigest,
  runMigrationPreflight,
  runVaultMigration,
  type MigrationIdentityCheckInput,
} from './core/migrationWizard';
import {
  VAULT_README_FILENAME,
  detectNestedProjectContext,
  generateVaultReadme,
  inspectVaultReadme,
  writeVaultReadme,
} from './core/vaultReadme';
import {
  createEphemeralGpgBackupEnv,
  setMigrationDecTouchPolicy,
  type EphemeralGpgBackupEnv,
} from './core/migrationTouchManager';
import {
  buildGpgCliSuggestions,
  parseGpgKeyInspections,
} from './core/identityInventory';
import {
  executeBrokeredHttpRequest,
  type BrokerHttpProxyDeps,
} from './broker/httpProxy';
import type {
  AccessContext,
  AddGitHubDeployKeyResult,
  BrokerPolicy,
  CloneVaultOptions,
  CloneVaultResult,
  CreateVaultOptions,
  GenerateAgePqKeyRequest,
  GenerateAgePqKeyResult,
  GhCliStatus,
  IdentityFileInspectionResult,
  IdentityInventory,
  IdentityRef,
  MigrationFinalizePartialIpcResponse,
  MigrationPreflightCheck,
  MigrationPreflightIpcRequest,
  MigrationProgress,
  MigrationRetryFailedIpcRequest,
  MigrationRunIpcRequest,
  MigrationRunIpcResponse,
  MigrationSessionIpcRequest,
  MigrationTouchStrategy,
  MountVaultOptions,
  PreviewVaultReadmeOptions,
  RecipientInfo,
  ReleaseNotesInfo,
  RotateRecipientsResult,
  SetVaultRemoteOptions,
  SetVaultRemoteResult,
  SshAuthMode,
  SshKeyInfo,
  TestRemoteOptions,
  TestRemoteResult,
  VaultConfig,
  VaultDescriptor,
  VaultEntry,
  VaultEntrySummary,
  VaultKind,
  VaultReadmeStatus,
  VaultRemoteInfo,
  VaultTestUnlockResult,
  VcsCapabilities,
  VcsKind,
  WriteVaultReadmeOptions,
  WriteVaultReadmeResult,
  YubiKeyListResult,
  YubiKeyProvisionEvent,
  YubiKeyProvisionStartRequest,
  YubiKeyUseExistingRequest,
  YubiKeyUseExistingResult,
} from './core/types';

// Ensure Void's managed binary directory (and common Homebrew paths on macOS) are discoverable when run from GUI launch contexts
ensureManagedBinOnPath();

let quickAccessWindow: BrowserWindow | null = null;
let quickCreateWindow: BrowserWindow | null = null;
let pendingQuickCreateDraft: QuickCreateDraft | null = null;
let dashboardWindow: BrowserWindow | null = null;
let dashboardReady = false;
let pendingShowDashboard = false;
let pendingDashboardAction: DashboardAction | null = null;
let pwgenWindow: BrowserWindow | null = null;
let pinentryWindow: BrowserWindow | null = null;
let firewallInterceptWindow: BrowserWindow | null = null;
let gatekeeperServer: GatekeeperServer | null = null;
let pendingGatekeeperResolve: ((res: GatekeeperPromptResponse) => void) | null = null;
let activeGatekeeperRequest: GatekeeperPromptRequest | null = null;
let activeGatekeeperAbortCleanup: (() => void) | null = null;
let activePinentryRequest: PinentryRequest | null = null;
let splashWindow: BrowserWindow | null = null;
let splashReadyPromise: Promise<void> | null = null;
let tray: Tray | null = null;
let currentConfig: AppConfig;
const voidUpdater = new VoidUpdater();
const fileTokenStore = new FileTokenStore();
const MAX_BINARY_SECRET_SIZE_BYTES = 50 * 1024 * 1024; // 50 MB
const voidDropRamStore = new VoidDropRamStore();
const vaultRegistry = new VaultRegistry();
let auditLog: AuditLog | null = null;
let brokerPolicyStore: BrokerPolicyStore | null = null;
const leaseManager = new LeaseManager();
const aiOrchestrator = new AiOrchestrator();
const ingestionService = new IngestionService({ aiOrchestrator });
const briefingService = new BriefingService({
  auditLog: {
    query: (filter) => getAuditLog().query(filter),
    verify: () => getAuditLog().verify(),
  },
  leaseManager,
  aiOrchestrator,
  getPostureReport: () =>
    runSecurityPostureAudit(currentConfig, {
      refreshPath: async () => {},
      getAgeVaults: async () => {
        const mounted = vaultRegistry
          .listVaults()
          .filter((v) => v.kind === 'void-native' || v.kind === 'age-git');
        const results = await Promise.all(
          mounted.map(async (v) => {
            try {
              const recipients = await vaultRegistry.get(v.id).getRecipients();
              return {
                id: v.id,
                alias: v.alias,
                kind: v.kind as 'void-native' | 'age-git',
                recipients,
                isDefault: v.isDefault,
              };
            } catch {
              return null;
            }
          })
        );
        return results.filter((x): x is NonNullable<typeof x> => x !== null);
      },
      getYubiKeyAgeSlots: async () => {
        const res = await listYubiKeyAgeSlots().catch(() => ({ slots: [] }));
        return res.slots;
      },
    }),
  getVaultEntries: async () => {
    const mounted = vaultRegistry.listVaults();
    const lists = await Promise.all(
      mounted.map(async (v) => {
        try {
          const backend = vaultRegistry.get(v.id);
          if (backend instanceof VoidNativeBackend && !backend.hasCachedIndex()) {
            return [];
          }
          const entries = await backend.list();
          return entries.map((entry) => ({
            ...entry,
            vaultId: entry.vaultId ?? v.id,
          }));
        } catch {
          return [];
        }
      })
    );
    return lists.flat();
  },
});
const policyCopilotService = new PolicyCopilotService({ aiOrchestrator });
const pasteGuard = new PasteGuard({ aiOrchestrator });
let firewallAllowlistStore: FirewallAllowlistStore | null = null;
let firewallInterceptController: FirewallInterceptController | null = null;
const dropPreflightScanner = new DropPreflightScanner({ pasteGuard });
const originBridge = new OriginBridge();
const targetInspector = new TargetInspector({
  isBrowserExtensionConnected: () => originBridge.hasFreshOrigin(),
});
const contextAwareness = new ContextAwareness({
  targetInspector,
  originBridge,
});
const clipboardWatcher = new ClipboardWatcher({
  clipboard,
  pasteGuard,
  targetInspector,
  originBridge,
});
let microModelDownloader: ModelDownloader | null = null;
let embeddedMicroProvider: EmbeddedMicroProvider | null = null;
const activeMicroDownloads = new Map<string, AbortController>();

function getMicroModelDownloader(): ModelDownloader {
  if (!microModelDownloader) {
    const baseDir =
      process.env.VITEST === 'true'
        ? path.join(os.tmpdir(), `void-test-ai-models-${process.pid}-${randomUUID()}`)
        : app.getPath('userData');
    microModelDownloader = new ModelDownloader({ modelsDir: getDefaultModelsDir(baseDir) });
  }
  return microModelDownloader;
}

function ensureEmbeddedMicroProviderRegistered(): EmbeddedMicroProvider {
  if (!embeddedMicroProvider) {
    embeddedMicroProvider = new EmbeddedMicroProvider({
      downloader: getMicroModelDownloader(),
      manifestEntry: getDefaultMicroModel(),
      isEnabled: () => Boolean(aiOrchestrator.getConfig().embeddedMicro?.enabled),
    });
    aiOrchestrator.registerProvider(embeddedMicroProvider);
  }
  return embeddedMicroProvider;
}

function resolveMicroManifestEntry(modelId?: string) {
  if (!modelId) return getDefaultMicroModel();
  const entry = getMicroModelById(modelId);
  if (!entry) {
    throw new AiSecurityError('INVALID_PAYLOAD', `Unknown micro model id: ${modelId}`);
  }
  return entry;
}

function cancelAllMicroDownloads(): void {
  for (const controller of activeMicroDownloads.values()) {
    controller.abort();
  }
  activeMicroDownloads.clear();
}

let cloudKeyStore: CloudKeyStore | null = null;

function getCloudKeyStore(): CloudKeyStore {
  if (!cloudKeyStore) {
    const filePath =
      process.env.VITEST === 'true'
        ? path.join(os.tmpdir(), `void-test-ai-cloud-keys-${process.pid}-${randomUUID()}.enc`)
        : path.join(app.getPath('userData'), DEFAULT_CLOUD_KEYS_FILENAME);
    cloudKeyStore = new CloudKeyStore({ filePath, safeStorage });
  }
  return cloudKeyStore;
}

function resolveVaultConfigForIndex(vaultId: string): VaultConfig | undefined {
  return getEffectiveVaultConfigs(currentConfig).find((vc) => vc.id === vaultId);
}

function getSemanticIndexFilePath(vaultId: string): string {
  const vc = resolveVaultConfigForIndex(vaultId);
  // Store inside void-native vault root; avoid age-git root so list() never treats ai-index.age as a secret entry.
  if (vc?.kind === 'void-native' && vc.path) {
    return path.join(vc.path, AI_INDEX_FILENAME);
  }
  const safeId = vaultId.replace(/[^a-zA-Z0-9._-]/g, '_');
  const baseDir =
    process.env.VITEST === 'true'
      ? path.join(os.tmpdir(), `void-test-ai-index-${process.pid}`)
      : path.join(app.getPath('userData'), 'ai-indices');
  return path.join(baseDir, safeId, AI_INDEX_FILENAME);
}

const semanticIndexManager = new SemanticIndexManager({
  getCryptoProvider: (vaultId) => {
    const vc = resolveVaultConfigForIndex(vaultId);
    if (vc && (vc.kind === 'void-native' || vc.kind === 'age-git')) {
      return createVaultAgeProvider(vc, {
        recipientsFilePath:
          vc.kind === 'age-git' && vc.path
            ? path.join(vc.path, AGE_RECIPIENTS_FILENAME)
            : undefined,
      });
    }
    return sharedAgeCryptoProvider;
  },
  getIndexFilePath: (vaultId) => getSemanticIndexFilePath(vaultId),
  getRecipients: (vaultId) => vaultRegistry.getRecipients(vaultId),
  onProgress: (progress: SemanticIndexProgressEvent) => {
    const windows = [dashboardWindow, quickAccessWindow];
    for (const win of windows) {
      if (win && !win.isDestroyed()) {
        win.webContents.send('ai:index-progress', progress);
      }
    }
  },
});

const docQaService = new DocQaService({
  aiOrchestrator,
  vaultReader: {
    getEntry: (vaultId, entryId) =>
      vaultRegistry.getEntry(vaultId, entryId, {
        caller: 'void-doc-qa',
        purpose: 'ram-only-doc-qa',
        userInitiated: true,
      }),
    readBinaryStream: (vaultId, entryId) =>
      vaultRegistry.readBinaryStream(vaultId, entryId, {
        caller: 'void-doc-qa',
        purpose: 'ram-only-doc-qa',
        userInitiated: true,
      }),
  },
});

function getTaxonomyReceiptFilePath(vaultId: string): string {
  const safeId = vaultId.replace(/[^a-zA-Z0-9._-]/g, '_');
  const baseDir =
    process.env.VITEST === 'true'
      ? path.join(os.tmpdir(), `void-test-taxonomy-receipts-${process.pid}`)
      : path.join(app.getPath('userData'), 'taxonomy-receipts');
  return path.join(baseDir, `${safeId}.json`);
}

const taxonomyService = new TaxonomyService({
  getVaultBackend: (vaultId) => vaultRegistry.get(vaultId),
  getVaultRepoPath: (vaultId) => resolveVaultConfigForIndex(vaultId)?.path,
  getVcsAdapter: async (_vaultId, repoPath) => detectVcsAdapter(repoPath),
  aiOrchestrator,
  semanticIndexManager,
  getReceiptFilePath: (vaultId) => getTaxonomyReceiptFilePath(vaultId),
});

function getBrokerPolicyStore(): BrokerPolicyStore {
  if (!brokerPolicyStore) {
    const filePath =
      process.env.VITEST === 'true'
        ? path.join(os.tmpdir(), `void-test-broker-policies-${process.pid}-${randomUUID()}.json`)
        : path.join(app.getPath('userData'), BROKER_POLICIES_FILENAME);
    brokerPolicyStore = new BrokerPolicyStore({ filePath });
  }
  return brokerPolicyStore;
}

function getAuditLog(): AuditLog {
  if (!auditLog) {
    const filePath =
      process.env.VITEST === 'true'
        ? path.join(os.tmpdir(), `void-test-audit-${process.pid}-${randomUUID()}.jsonl`)
        : path.join(app.getPath('userData'), DEFAULT_AUDIT_LOG_FILENAME);
    auditLog = new AuditLog({ filePath });
  }
  return auditLog;
}

function getFirewallAllowlistStore(): FirewallAllowlistStore {
  if (!firewallAllowlistStore) {
    const filePath =
      process.env.VITEST === 'true'
        ? path.join(os.tmpdir(), `void-test-firewall-allowlist-${process.pid}-${randomUUID()}.json`)
        : path.join(app.getPath('userData'), FIREWALL_ALLOWLIST_FILENAME);
    firewallAllowlistStore = new FirewallAllowlistStore({ filePath });
  }
  return firewallAllowlistStore;
}

function broadcastFirewallInterceptChanged(intercept: FirewallInterceptView | null): void {
  const targets = [firewallInterceptWindow, dashboardWindow];
  for (const win of targets) {
    if (win && !win.isDestroyed()) {
      win.webContents.send('firewall:intercept-changed', intercept);
    }
  }
  if (intercept && process.env.VITEST !== 'true') {
    void showFirewallInterceptWindow();
  }
}

async function showFirewallInterceptWindow(): Promise<void> {
  if (!firewallInterceptWindow || firewallInterceptWindow.isDestroyed()) {
    const useDevServer = await checkDevServer();
    createFirewallInterceptWindow(useDevServer);
  }
  if (!firewallInterceptWindow || firewallInterceptWindow.isDestroyed()) return;
  firewallInterceptWindow.setContentProtection(true);
  centerWindowOnCursorDisplay(firewallInterceptWindow);
  firewallInterceptWindow.show();
  firewallInterceptWindow.focus();
}

function getFirewallInterceptController(): FirewallInterceptController {
  if (!firewallInterceptController) {
    firewallInterceptController = new FirewallInterceptController({
      allowlistStore: getFirewallAllowlistStore(),
      auditLog: getAuditLog(),
      onChanged: broadcastFirewallInterceptChanged,
    });
  }
  return firewallInterceptController;
}

function createFirewallInterceptWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  firewallInterceptWindow = new BrowserWindow({
    width: 560,
    height: 460,
    frame: false,
    resizable: false,
    minimizable: false,
    maximizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: false,
    transparent: true,
    title: 'Void Privacy Firewall',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  applyWindowSecurityGuards(firewallInterceptWindow, useDevServer);
  // Enforce screen-capture protection unconditionally on Firewall Intercept window.
  firewallInterceptWindow.setContentProtection(true);

  const devServerUrl = 'http://localhost:5173/?mode=firewall-intercept';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}?mode=firewall-intercept`;
  if (useDevServer && !app.isPackaged) {
    firewallInterceptWindow.loadURL(devServerUrl);
  } else {
    firewallInterceptWindow.loadURL(localFilePath);
  }

  firewallInterceptWindow.on('close', (e) => {
    const active = firewallInterceptController?.getActiveIntercept();
    if (active) {
      void firewallInterceptController?.resolveIntercept(active.sessionId, 'cancel');
    }
    if (!(app as any).isQuitting && process.env.E2E_TEST !== 'true') {
      e.preventDefault();
      firewallInterceptWindow?.hide();
    }
    return false;
  });
}

function recordAuditEvent(input: AuditLogInput): void {
  try {
    void getAuditLog()
      .append(input)
      .catch((err) => {
        console.error('Failed to append audit log entry:', err);
      });
  } catch (err) {
    console.error('Failed to record audit log event:', err);
  }
}

let lastYubiKeyTouchProbeAt = 0;
let inFlightYubiKeyTouchProbe: Promise<void> | null = null;
let activeTouchHintPromptId: string | null = null;
let touchAttentionFlashing = false;

function setTouchAttentionFlash(active: boolean): void {
  if (process.env.VITEST === 'true' || process.env.E2E_TEST === 'true') return;
  if (active === touchAttentionFlashing) return;
  touchAttentionFlashing = active;
  if (dashboardWindow && !dashboardWindow.isDestroyed() && typeof dashboardWindow.flashFrame === 'function') {
    dashboardWindow.flashFrame(active);
  }
  if (active && process.platform === 'darwin' && typeof app.dock?.bounce === 'function') {
    app.dock.bounce('informational');
  }
}

const hardwareTouchController = new HardwareTouchHintController({
  initialPolicy: 'unknown',
  onShowHint: (secretLabel, afterPinAccepted) => {
    showHardwareTouchHint(secretLabel, afterPinAccepted);
  },
  onHideHint: () => {
    hideHardwareTouchHint();
  },
  onRefreshUnknownPolicy: (force) => {
    refreshYubiKeyTouchPolicyIfUnknown(force);
  },
});

function refreshYubiKeyTouchPolicyIfUnknown(force = false): void {
  if (process.env.VITEST === 'true' || process.env.E2E_TEST === 'true') return;
  if (hardwareTouchController.getPolicy() !== 'unknown' || inFlightYubiKeyTouchProbe) return;
  const now = Date.now();
  if (!force && now - lastYubiKeyTouchProbeAt < 30_000) return;
  lastYubiKeyTouchProbeAt = now;
  inFlightYubiKeyTouchProbe = probeYubiKeyTouchPolicies()
    .then((policies) => {
      if (policies.detected) {
        hardwareTouchController.setPolicy(policies.dec);
      }
    })
    .catch(() => {})
    .finally(() => {
      inFlightYubiKeyTouchProbe = null;
    });
}

function showHardwareTouchHint(secretLabel: string, afterPinAccepted: boolean): void {
  if (process.env.VITEST === 'true' || process.env.E2E_TEST === 'true') return;
  if (!hardwareTouchController.canShowHint() || pendingGatekeeperResolve || !pinentryWindow || pinentryWindow.isDestroyed()) {
    return;
  }
  const win = pinentryWindow;
  const policy = hardwareTouchController.getPolicy();
  const promptId = generateGatekeeperPromptId('touch-hint');
  activeTouchHintPromptId = promptId;
  const req: GatekeeperPromptRequest = {
    id: promptId,
    mode: 'hardware-touch',
    payload: {
      title: 'Touch your YubiKey',
      message: 'Tap the metal contact on your YubiKey to confirm decryption.',
      ...(secretLabel ? { secretLabel } : {}),
      mechanism: 'yubikey-openpgp',
      ...(policy !== 'unknown' ? { policy } : {}),
      afterPinAccepted,
    },
  };
  const deliver = () => {
    if (
      !hardwareTouchController.isHintVisible() ||
      !hardwareTouchController.canShowHint() ||
      pendingGatekeeperResolve ||
      win.isDestroyed()
    ) {
      return;
    }
    centerWindowOnCursorDisplay(win);
    win.webContents.send('gatekeeper:prompt', req);
    try {
      win.setAlwaysOnTop(true, 'screen-saver');
    } catch {
      win.setAlwaysOnTop(true);
    }
    if (typeof win.showInactive === 'function') {
      win.showInactive();
    } else {
      win.show();
    }
    if (typeof win.moveTop === 'function') {
      win.moveTop();
    }
    setTouchAttentionFlash(true);
  };
  if (win.webContents.isLoading && win.webContents.isLoading()) {
    win.webContents.once('did-finish-load', deliver);
  } else {
    deliver();
  }
}

function hideHardwareTouchHint(): void {
  const hintId = activeTouchHintPromptId;
  activeTouchHintPromptId = null;
  setTouchAttentionFlash(false);
  if (pinentryWindow && !pinentryWindow.isDestroyed() && !pendingGatekeeperResolve) {
    pinentryWindow.webContents.send('gatekeeper:dismiss', hintId ? { id: hintId } : {});
    pinentryWindow.hide();
  }
}

async function withGpgDecryptTracking<T>(
  secretPath: string,
  fn: () => Promise<T>
): Promise<{ value: T; hardwareTouchVerified: boolean; touchPolicy?: YubiKeyTouchPolicy }> {
  hardwareTouchController.beginDecrypt(secretPath);
  try {
    const value = await fn();
    const result = hardwareTouchController.endDecrypt(true);
    return {
      value,
      ...result,
    };
  } catch (err) {
    hardwareTouchController.endDecrypt(false);
    throw err;
  }
}

function getVaultKindSafe(vaultId?: string): string | undefined {
  if (!vaultId) return undefined;
  return vaultRegistry.listVaults().find((v) => v.id === vaultId)?.kind;
}

vaultRegistry.setAuditHook((event) => {
  const vaultKind = getVaultKindSafe(event.vaultId);
  const touchPolicy = hardwareTouchController.getPolicy();
  const gpgTouchVerified =
    event.eventType === 'vault_read' &&
    event.decision === 'approved' &&
    (vaultKind === 'gopass' || !vaultKind) &&
    isHardwareTouchPolicyActive(touchPolicy);
  recordAuditEvent({
    eventType: event.eventType,
    decision: event.decision,
    caller: {
      id: event.caller || 'void-ui',
      ...(event.callerPid !== undefined ? { pid: event.callerPid } : {}),
      verified: event.caller !== undefined && event.caller !== 'unknown',
    },
    targetHandle: event.targetHandle,
    touchVerified: gpgTouchVerified,
    metadata: {
      operation: event.operation,
      vaultId: event.vaultId,
      ...(gpgTouchVerified
        ? { touchSource: 'yubikey-openpgp', touchPolicy }
        : {}),
      ...(event.errorCode ? { errorCode: event.errorCode } : {}),
    },
  });
});
const openPgpCryptoProvider = new OpenPgpCryptoProvider();
const openPgpSigningProvider = new OpenPgpSigningProvider();
let signingProviderRegistry: SigningProviderRegistry | null = null;

function getSigningProviderRegistry(): SigningProviderRegistry {
  if (!signingProviderRegistry) {
    const userDataDir =
      process.env.VITEST === 'true'
        ? path.join(os.tmpdir(), `void-test-signing-${process.pid}-${randomUUID()}`)
        : app.getPath('userData');
    const ed25519Provider = new Ed25519SigningProvider({
      userDataDir,
      safeStorage,
    });
    signingProviderRegistry = new SigningProviderRegistry({
      ed25519Provider,
      openPgpProvider: openPgpSigningProvider,
    });
  }
  return signingProviderRegistry;
}
const AGE_SECRET_KEY_LINE_RE = /^AGE-SECRET-KEY-/i;
const CONTROL_CHAR_LINE_RE = /[\r\n\0]/;
const approvedVaultDirectories = new Set<string>();

function sanitizeIdentityListDefensive(list: string[] | undefined): string[] {
  if (!Array.isArray(list)) return [];
  const cleaned: string[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    if (typeof item !== 'string') continue;
    if (CONTROL_CHAR_LINE_RE.test(item)) continue;
    const trimmed = item.trim();
    if (!trimmed || AGE_SECRET_KEY_LINE_RE.test(trimmed)) continue;
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      cleaned.push(trimmed);
    }
  }
  return cleaned;
}

const agePluginGatekeeperBridge = new AgePluginGatekeeperBridge({
  requestPrompt: (req, signal) => showGatekeeperPrompt(req, signal),
  onDismiss: (promptId) => dismissGatekeeperPrompt(promptId),
  headless: process.env.VITEST === 'true' || process.env.E2E_TEST === 'true',
});

const biometricGatekeeperBridge = new BiometricGatekeeperBridge({
  requestPrompt: (req, signal) => showGatekeeperPrompt(req, signal),
  onDismiss: (promptId) => dismissGatekeeperPrompt(promptId),
  osProvider: createElectronBiometricProvider(systemPreferences),
});

function createAgePromptHandler(): AgePromptHandler {
  return agePluginGatekeeperBridge.createHandler();
}

const sharedAgeCryptoProvider = new AgeCryptoProvider({
  promptHandler: createAgePromptHandler(),
});
sharedAgeCryptoProvider.setPromptHandler(createAgePromptHandler());
interface PendingMigrationSession {
  sessionId: string;
  stagingPath: string;
  stagingBackend: AgeGitBackend | VoidNativeBackend;
  sourceVaultId: string;
  source: ReturnType<typeof vaultRegistry.get>;
  sourceDesc?: VaultDescriptor;
  targetVaultId: string;
  targetAlias: string;
  targetPath: string;
  targetKind: 'void-native' | 'age-git';
  resolvedVcs: VcsKind;
  recipients: RecipientInfo[];
  identityFilePath: string;
  identityFileToken?: string;
  postMigrationIdentityPath?: string;
  postMigrationIdentityFileToken?: string;
  failedEntryIds: string[];
  totalEntries: number;
  migratedEntries: number;
  binaryEntries: number;
  sourceEntryDigests: Array<{ path: string; hash: string }>;
  targetEntryDigests: Array<{ path: string; hash: string }>;
  usedStrategy: MigrationTouchStrategy;
  expectHardwareTouch: boolean;
  remoteUrl?: string;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
  pushAfterMigration?: boolean;
  writeReadme?: boolean;
  overwriteReadme?: boolean;
}

let activeMigrationController: AbortController | null = null;
let pendingMigrationSession: PendingMigrationSession | null = null;
let activeYubiKeyProvisionSession: YubiKeyProvisionSession | null = null;

async function cleanupPendingMigrationSession(sessionId?: string): Promise<void> {
  const session = pendingMigrationSession;
  if (!session) return;
  if (sessionId && session.sessionId !== sessionId) return;
  pendingMigrationSession = null;
  if (session.identityFileToken) {
    fileTokenStore.release(session.identityFileToken);
  }
  if (session.postMigrationIdentityFileToken) {
    fileTokenStore.release(session.postMigrationIdentityFileToken);
  }
  await fsPromises.rm(session.stagingPath, { recursive: true, force: true }).catch(() => {});
}

async function promoteStagedMigration(
  session: PendingMigrationSession
): Promise<VaultDescriptor | undefined> {
  if (session.writeReadme) {
    try {
      const nested = await detectNestedProjectContext(session.targetPath);
      const readmeContent = generateVaultReadme({
        alias: session.targetAlias,
        kind: session.targetKind,
        vcs: session.resolvedVcs,
        isNested: nested.isNested,
        relativeSubdir: nested.relativeSubdir,
        remoteUrl: session.remoteUrl,
      });
      await fsPromises.writeFile(
        path.join(session.stagingPath, VAULT_README_FILENAME),
        readmeContent,
        'utf8'
      );
    } catch (err) {
      console.warn(`Failed to write README.md during migration for '${session.targetVaultId}':`, err);
    }
  }

  await session.stagingBackend.commitBatch('void: migrate entries from GPG to Age PQ');

  // If targetPath already exists as an empty directory, remove placeholder before atomic rename.
  if (await pathExists(session.targetPath)) {
    const entries = await fsPromises.readdir(session.targetPath);
    if (entries.length > 0) {
      throw new Error(`Target directory '${session.targetPath}' is no longer empty.`);
    }
    await fsPromises.rmdir(session.targetPath);
  }
  await fsPromises.rename(session.stagingPath, session.targetPath);

  const existingConfigs = getEffectiveVaultConfigs(currentConfig);
  const finalIdentityPaths = session.postMigrationIdentityPath
    ? [session.postMigrationIdentityPath]
    : [session.identityFilePath];
  const newTargetConfig: VaultConfig = {
    id: session.targetVaultId,
    alias: session.targetAlias,
    kind: session.targetKind,
    path: session.targetPath,
    isDefault: false,
    vcs: session.resolvedVcs,
    identityPaths: finalIdentityPaths,
    ...(session.remoteUrl ? { remoteUrl: session.remoteUrl } : {}),
    ...(session.sshAuthMode ? { sshAuthMode: session.sshAuthMode } : {}),
    ...(session.sshKeyPath ? { sshKeyPath: session.sshKeyPath } : {}),
  };

  if (session.remoteUrl) {
    try {
      const sshKeyPath = session.sshAuthMode === 'void-managed' ? session.sshKeyPath : undefined;
      const adapter = await createVcsSyncAdapter({
        repoPath: session.targetPath,
        preferredVcs: session.resolvedVcs,
        sshKeyPath,
      });
      await adapter.setRemote?.(session.targetPath, session.remoteUrl);
    } catch (err) {
      console.warn(`Failed to attach remote URL to migrated vault '${session.targetVaultId}':`, err);
    }
  }

  // Mark original source vault read-only without modifying its contents or switching default yet.
  const updatedConfigs = existingConfigs.map((vc) =>
    vc.id === session.sourceVaultId ? { ...vc, readOnly: true } : vc
  );
  updatedConfigs.push(newTargetConfig);

  if (session.sourceDesc) {
    vaultRegistry.unregister(session.sourceDesc.id);
    vaultRegistry.register(session.source, {
      alias: session.sourceDesc.alias,
      isDefault: session.sourceDesc.isDefault,
      readOnly: true,
      vcs: session.sourceDesc.vcs,
      path: session.sourceDesc.path,
      needsRotation: session.sourceDesc.needsRotation,
      identityFileNames: session.sourceDesc.identityFileNames,
      remoteUrl: session.sourceDesc.remoteUrl,
      sshAuthMode: session.sourceDesc.sshAuthMode,
    });
  }

  const finalBackend = createVaultBackendFromConfig(newTargetConfig);
  vaultRegistry.register(finalBackend, {
    alias: session.targetAlias,
    isDefault: false,
    vcs: session.resolvedVcs,
    path: session.targetPath,
    identityFileNames: getIdentityFileNames(newTargetConfig),
    remoteUrl: newTargetConfig.remoteUrl,
    sshAuthMode: newTargetConfig.sshAuthMode,
  });
  persistVaultConfigs(updatedConfigs);

  if (session.remoteUrl && session.pushAfterMigration) {
    finalBackend.sync().catch((err) => {
      console.error(`Post-migration remote push failed for '${session.targetVaultId}':`, err);
    });
  }

  if (session.identityFileToken) {
    fileTokenStore.release(session.identityFileToken);
  }
  if (session.postMigrationIdentityFileToken) {
    fileTokenStore.release(session.postMigrationIdentityFileToken);
  }

  return findVaultDescriptor(session.targetVaultId);
}

function createMigrationProgressEmitter(): {
  emit: (progress: MigrationProgress) => void;
  clearFlash: () => void;
} {
  let flashing = false;
  const clearFlash = () => {
    if (flashing) {
      flashing = false;
      if (dashboardWindow && !dashboardWindow.isDestroyed() && typeof dashboardWindow.flashFrame === 'function') {
        dashboardWindow.flashFrame(false);
      }
    }
  };
  const emit = (progress: MigrationProgress) => {
    if (dashboardWindow && !dashboardWindow.isDestroyed()) {
      dashboardWindow.webContents.send('vault:migration-progress', progress);
      if (progress.waitingForTouch && !dashboardWindow.isFocused()) {
        if (!flashing) {
          flashing = true;
          if (typeof dashboardWindow.flashFrame === 'function') {
            dashboardWindow.flashFrame(true);
          }
          if (process.platform === 'darwin' && typeof app.dock?.bounce === 'function') {
            app.dock.bounce('informational');
          }
        }
      } else if (progress.waitingForTouch === false) {
        clearFlash();
      }
    }
  };
  return { emit, clearFlash };
}

function computeLocationKey(filePath: string): string {
  const parsed = path.parse(path.resolve(filePath));
  // On Windows, `parsed.root` uniquely identifies the drive letter (e.g. "E:\\").
  // On POSIX, group by mount volume prefix (e.g. "/Volumes/USB1" or "/media/user/USB1") or parent directory.
  let scope = parsed.root;
  const parts = path.resolve(filePath).split(path.sep).filter(Boolean);
  if (process.platform === 'darwin' && parts[0] === 'Volumes' && parts[1]) {
    scope = `/Volumes/${parts[1]}`;
  } else if (process.platform === 'linux' && (parts[0] === 'media' || parts[0] === 'run')) {
    scope = `/${parts.slice(0, Math.min(parts.length, 4)).join('/')}`;
  } else if (process.platform !== 'win32') {
    scope = path.dirname(path.resolve(filePath));
  }
  const normalized = process.platform === 'win32' ? scope.toLowerCase() : scope;
  return createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 16);
}

function createVaultAgeProvider(
  vc?: Pick<VaultConfig, 'identityPaths' | 'pluginIdentities'>,
  extra: { recipientsFilePath?: string } = {}
): AgeCryptoProvider {
  const provider = new AgeCryptoProvider({
    ...(extra.recipientsFilePath ? { recipientsFilePath: extra.recipientsFilePath } : {}),
    identityPaths: sanitizeIdentityListDefensive(vc?.identityPaths),
    pluginIdentities: sanitizeIdentityListDefensive(vc?.pluginIdentities),
  });
  provider.setPromptHandler(createAgePromptHandler());
  return provider;
}

function normalizeDirectoryPath(rawPath: string): string {
  const resolved = path.resolve(rawPath.trim());
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isSystemRootOrForbiddenPath(rawPath: string): boolean {
  const resolved = path.resolve(rawPath.trim());
  const parsed = path.parse(resolved);
  if (resolved === parsed.root) {
    return true;
  }
  const normalized = process.platform === 'win32' ? resolved.toLowerCase() : resolved;
  const winForbidden = [
    process.env.WINDIR ? path.resolve(process.env.WINDIR).toLowerCase() : 'c:\\windows',
    'c:\\program files',
    'c:\\program files (x86)',
    'c:\\programdata',
  ];
  const posixForbidden = ['/etc', '/usr', '/bin', '/sbin', '/boot', '/dev', '/proc', '/sys', '/system', '/library'];
  const forbidden = process.platform === 'win32' ? winForbidden : posixForbidden;
  return forbidden.some((prefix) => normalized === prefix || normalized.startsWith(prefix + path.sep));
}

function approveVaultDirectory(dirPath: string): void {
  if (dirPath && dirPath.trim()) {
    approvedVaultDirectories.add(normalizeDirectoryPath(dirPath));
  }
}

async function resolveDefaultVaultDirectory(alias?: string): Promise<string> {
  const baseSlug = slugifyVaultId((alias || '').trim() || 'personal');
  const vaultsRoot = path.join(os.homedir(), '.void', 'vaults');
  const mountedNormalized = new Set(
    [
      ...(currentConfig?.vaults ?? []).map((v) => v.path),
      ...vaultRegistry.listVaults().map((v) => v.path || ''),
    ]
      .filter(Boolean)
      .map((p) => normalizeDirectoryPath(p))
  );

  for (let i = 1; i <= 50; i += 1) {
    const folderName = i === 1 ? baseSlug : `${baseSlug}-${i}`;
    const candidate = path.join(vaultsRoot, folderName);
    if (mountedNormalized.has(normalizeDirectoryPath(candidate))) {
      continue;
    }
    try {
      const entries = await fsPromises.readdir(candidate);
      if (entries.length === 0) {
        approveVaultDirectory(candidate);
        return candidate;
      }
    } catch (err: any) {
      if (err?.code === 'ENOENT') {
        approveVaultDirectory(candidate);
        return candidate;
      }
    }
  }

  const fallback = path.join(vaultsRoot, `${baseSlug}-${randomBytes(3).toString('hex')}`);
  approveVaultDirectory(fallback);
  return fallback;
}

function assertApprovedVaultDirectory(rawPath: string): string {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new Error('Vault directory path is required.');
  }
  const resolved = path.resolve(rawPath.trim());
  if (isSystemRootOrForbiddenPath(resolved)) {
    throw new PolicyViolationError(
      `Refusing to use OS root or system directory as a vault path: "${resolved}".`
    );
  }
  const normalized = normalizeDirectoryPath(resolved);
  if (approvedVaultDirectories.has(normalized)) {
    return resolved;
  }
  const configuredPaths = [
    ...(currentConfig?.vaults ?? []).map((v) => v.path),
    ...vaultRegistry.listVaults().map((v) => v.path || ''),
  ].filter(Boolean);
  for (const existing of configuredPaths) {
    if (normalizeDirectoryPath(existing) === normalized) {
      return resolved;
    }
  }
  throw new PolicyViolationError(
    'Vault directory must be selected using the Browse dialog before creating, mounting, or migrating.'
  );
}

function getPolicyAnchorsFilePath(): string | null {
  try {
    if (typeof app?.getPath === 'function') {
      const userData = app.getPath('userData');
      if (userData) {
        return path.join(userData, 'broker-policy-anchors.json');
      }
    }
  } catch {
    // Ignore in environments without app.getPath
  }
  return null;
}

async function readAllPolicyAnchors(): Promise<Record<string, Record<string, BrokerPolicy>>> {
  const filePath = getPolicyAnchorsFilePath();
  if (!filePath) return {};
  try {
    const raw = await fsPromises.readFile(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, Record<string, BrokerPolicy>>;
    }
  } catch (err: any) {
    if (err?.code !== 'ENOENT') {
      console.error('Failed to read broker policy anchors:', err);
    }
  }
  return {};
}

async function loadTrustedPoliciesForVault(vaultId: string): Promise<Record<string, BrokerPolicy>> {
  const all = await readAllPolicyAnchors();
  const bucket = all[vaultId];
  return bucket && typeof bucket === 'object' && !Array.isArray(bucket) ? bucket : {};
}

async function saveTrustedPoliciesForVault(
  vaultId: string,
  policies: Record<string, BrokerPolicy>
): Promise<void> {
  const filePath = getPolicyAnchorsFilePath();
  if (!filePath) return;
  const all = await readAllPolicyAnchors();
  all[vaultId] = policies;
  const dir = path.dirname(filePath);
  await fsPromises.mkdir(dir, { recursive: true });
  const tmpPath = `${filePath}.${randomBytes(4).toString('hex')}.tmp`;
  await fsPromises.writeFile(tmpPath, `${JSON.stringify(all, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });
  await fsPromises.rename(tmpPath, filePath);
}

async function pathExists(targetPath: string): Promise<boolean> {
  try {
    await fsPromises.access(targetPath);
    return true;
  } catch {
    return false;
  }
}

async function writeVoidNativeHeader(repoPath: string, recipients: RecipientInfo[]): Promise<void> {
  await fsPromises.mkdir(path.join(repoPath, 'entries'), { recursive: true });
  await fsPromises.mkdir(path.join(repoPath, 'blobs'), { recursive: true });
  const header = {
    format: VOID_NATIVE_FORMAT,
    version: VOID_NATIVE_VERSION,
    cryptoSuite: DEFAULT_CRYPTO_SUITE,
    recipients: recipients.map((r) => ({
      id: r.id,
      kind: r.kind,
      ...(r.isPostQuantum !== undefined ? { isPostQuantum: r.isPostQuantum } : {}),
      ...(r.isHardwareBacked !== undefined ? { isHardwareBacked: r.isHardwareBacked } : {}),
    })),
    createdAt: Date.now(),
  };
  const headerPath = path.join(repoPath, 'vault.json');
  const tmpPath = `${headerPath}.${randomBytes(4).toString('hex')}.tmp`;
  await fsPromises.writeFile(tmpPath, `${JSON.stringify(header, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });
  await fsPromises.rename(tmpPath, headerPath);
}

function getIdentityFileNames(vc: Pick<VaultConfig, 'identityPaths'>): string[] | undefined {
  const paths = sanitizeIdentityListDefensive(vc.identityPaths);
  return paths.length > 0 ? paths.map((p) => path.basename(p)) : undefined;
}

function assertGopassStoreWritable(secretPath?: string): void {
  const configuredVaults = Array.isArray(currentConfig?.vaults) ? currentConfig.vaults : [];
  const gopassVaults = configuredVaults.filter((vc) => vc.kind === 'gopass');
  if (gopassVaults.length === 0) {
    return;
  }
  let matched: VaultConfig | undefined;
  if (secretPath) {
    const cleanPath = secretPath.replace(/^\/+/, '');
    matched = gopassVaults.find((vc) => {
      const alias = vc.legacyStoreAlias;
      return Boolean(
        alias &&
          alias !== 'root' &&
          alias !== 'all' &&
          (cleanPath === alias || cleanPath.startsWith(`${alias}/`))
      );
    });
  }
  if (!matched) {
    matched = gopassVaults.find(
      (vc) =>
        vc.id === 'default' ||
        vc.isDefault === true ||
        vc.legacyStoreAlias === 'root' ||
        vc.legacyStoreAlias === 'all'
    );
  }
  if (matched?.readOnly) {
    throw new PolicyViolationError(
      'Vault is read-only. Changes are blocked while preserved after migration.'
    );
  }
}

function updateVaultConfigAndRegistryMeta(
  vaultId: string,
  patch: Partial<
    Pick<
      VaultConfig,
      'needsRotation' | 'identityPaths' | 'readOnly' | 'remoteUrl' | 'sshAuthMode' | 'sshKeyPath' | 'vcs'
    >
  >,
  options: { reregisterBackend?: boolean } = {}
): VaultConfig | undefined {
  const existingConfigs = getEffectiveVaultConfigs(currentConfig);
  let updatedTarget: VaultConfig | undefined;
  const nextConfigs = existingConfigs.map((vc) => {
    if (vc.id !== vaultId) return vc;
    updatedTarget = { ...vc, ...patch };
    if ('remoteUrl' in patch && !patch.remoteUrl) {
      delete updatedTarget.remoteUrl;
    }
    if ('sshKeyPath' in patch && !patch.sshKeyPath) {
      delete updatedTarget.sshKeyPath;
    }
    return updatedTarget;
  });
  if (!updatedTarget) {
    return undefined;
  }
  persistVaultConfigs(nextConfigs);
  if (vaultRegistry.has(vaultId)) {
    const existingDesc = findVaultDescriptor(vaultId);
    const backend = options.reregisterBackend
      ? createVaultBackendFromConfig(updatedTarget)
      : vaultRegistry.get(vaultId);
    vaultRegistry.unregister(vaultId);
    vaultRegistry.register(backend, {
      alias: updatedTarget.alias,
      isDefault: existingDesc?.isDefault ?? updatedTarget.isDefault,
      readOnly: updatedTarget.readOnly,
      vcs: updatedTarget.vcs,
      path: updatedTarget.path || undefined,
      needsRotation: updatedTarget.needsRotation,
      identityFileNames: getIdentityFileNames(updatedTarget),
      remoteUrl: updatedTarget.remoteUrl,
      sshAuthMode: updatedTarget.sshAuthMode,
    });
  }
  return updatedTarget;
}

async function commitVaultVcsBestEffort(repoPath: string, preferredVcs: VcsKind | undefined, message: string): Promise<void> {
  try {
    const vcsAdapter = await createVcsSyncAdapter({ repoPath, preferredVcs });
    await vcsAdapter.commit(repoPath, message);
  } catch (err) {
    console.warn(`Best-effort VCS commit failed at '${repoPath}':`, err);
  }
}

async function readStreamIntoLimitedBuffer(
  stream: NodeJS.ReadableStream,
  maxBytes: number
): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  try {
    for await (const rawChunk of stream as AsyncIterable<Buffer | Uint8Array | string>) {
      const chunkBuf = Buffer.isBuffer(rawChunk)
        ? Buffer.from(rawChunk)
        : rawChunk instanceof Uint8Array
          ? Buffer.from(rawChunk)
          : Buffer.from(String(rawChunk), 'utf8');
      totalBytes += chunkBuf.byteLength;
      if (totalBytes > maxBytes) {
        chunkBuf.fill(0);
        if (typeof (stream as unknown as { destroy?: () => void }).destroy === 'function') {
          (stream as unknown as { destroy: () => void }).destroy();
        }
        throw new Error(`Binary secret exceeds maximum allowed size (${maxBytes} bytes).`);
      }
      chunks.push(chunkBuf);
    }
    return Buffer.concat(chunks, totalBytes);
  } finally {
    for (const chunk of chunks) {
      chunk.fill(0);
    }
    chunks.length = 0;
  }
}

function slugifyVaultId(alias: string): string {
  const cleaned = alias
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    throw new Error(`Invalid vault alias: "${alias}". Use letters, numbers, hyphens, or underscores.`);
  }
  return cleaned;
}

function getEffectiveVaultConfigs(config: AppConfig): VaultConfig[] {
  if (Array.isArray(config.vaults) && config.vaults.length > 0) {
    return config.vaults;
  }
  if (typeof migrateLegacyGopassConfig === 'function') {
    return migrateLegacyGopassConfig(config);
  }
  return [];
}

function broadcastConfigChanged() {
  quickAccessWindow?.webContents.send('config:changed', currentConfig);
  quickCreateWindow?.webContents.send('config:changed', currentConfig);
  pwgenWindow?.webContents.send('config:changed', currentConfig);
  dashboardWindow?.webContents.send('config:changed', currentConfig);
  pinentryWindow?.webContents.send('config:changed', currentConfig);
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.webContents.send('config:changed', currentConfig);
  }
}

function persistVaultConfigs(nextVaults: VaultConfig[]) {
  currentConfig = {
    ...currentConfig,
    vaults: nextVaults,
  };
  saveConfig(currentConfig);
  broadcastConfigChanged();
}

function getVaultSshKeyPath(vc?: Pick<VaultConfig, 'sshAuthMode' | 'sshKeyPath'>): string | undefined {
  if (!vc || vc.sshAuthMode !== 'void-managed' || !vc.sshKeyPath) {
    return undefined;
  }
  return vc.sshKeyPath;
}

function createVaultBackendFromConfig(vc: VaultConfig) {
  const sshKeyPath = getVaultSshKeyPath(vc);
  const vcsOpts = sshKeyPath ? { sshKeyPath } : undefined;
  if (vc.kind === 'gopass') {
    const storePrefix =
      vc.legacyStoreAlias && vc.legacyStoreAlias !== 'root' && vc.legacyStoreAlias !== 'all'
        ? vc.legacyStoreAlias
        : undefined;
    return new GopassBackend({
      id: vc.id,
      storePath: vc.path || undefined,
      storePrefix,
    });
  }
  if (vc.kind === 'age-git') {
    const vcsAdapter =
      vc.vcs === 'git' ? new GitSyncAdapter(undefined, vcsOpts) : new JjSyncAdapter(undefined, vcsOpts);
    const ageProvider = createVaultAgeProvider(vc, {
      recipientsFilePath: vc.path ? path.join(vc.path, AGE_RECIPIENTS_FILENAME) : undefined,
    });
    return new AgeGitBackend({
      id: vc.id,
      repoPath: vc.path,
      cryptoProvider: ageProvider,
      vcsAdapter,
      fallbackVcsAdapter: new GitSyncAdapter(undefined, vcsOpts),
      preferredVcs: vc.vcs,
    });
  }
  const vcsAdapter =
    vc.vcs === 'git' ? new GitSyncAdapter(undefined, vcsOpts) : new JjSyncAdapter(undefined, vcsOpts);
  return new VoidNativeBackend({
    id: vc.id,
    repoPath: vc.path,
    cryptoProvider: createVaultAgeProvider(vc),
    vcsAdapter,
    fallbackVcsAdapter: new GitSyncAdapter(undefined, vcsOpts),
    preferredVcs: vc.vcs,
    loadTrustedPolicies: () => loadTrustedPoliciesForVault(vc.id),
    saveTrustedPolicies: (policies) => saveTrustedPoliciesForVault(vc.id, policies),
  });
}

const detectedRemoteCache = new Map<string, string | null>();
const releaseNotesCache = new Map<string, ReleaseNotesInfo>();

async function resolveVaultRepoPath(desc: VaultDescriptor): Promise<string> {
  if (desc.path && desc.path.trim()) {
    return desc.path.trim();
  }
  if (desc.kind === 'gopass') {
    if (desc.alias && desc.alias !== 'root' && desc.alias !== 'all') {
      try {
        const mounts = await listMounts();
        const match = mounts.find((m) => m.alias === desc.alias);
        if (match?.path && (await pathExists(match.path))) {
          return match.path;
        }
      } catch {
        // Fall through to root path resolution
      }
    }
    const configured = await execReadOnlyText(getGopassPath(), ['config', 'mounts.path']);
    const cleaned = (configured || '').trim();
    if (cleaned && (await pathExists(cleaned))) {
      return cleaned;
    }
    const candidates = [
      process.env.LOCALAPPDATA ? path.join(process.env.LOCALAPPDATA, 'gopass', 'stores', 'root') : '',
      path.join(os.homedir(), 'AppData', 'Local', 'gopass', 'stores', 'root'),
      path.join(os.homedir(), '.local', 'share', 'gopass', 'stores', 'root'),
      path.join(os.homedir(), '.password-store'),
    ].filter(Boolean);
    for (const candidate of candidates) {
      if (await pathExists(candidate)) {
        return candidate;
      }
    }
  }
  throw new Error(`Vault '${desc.alias}' does not have a filesystem repository path.`);
}

async function detectRemoteForVaultDescriptor(
  desc: VaultDescriptor,
  vc?: VaultConfig
): Promise<string | null> {
  if (vc?.remoteUrl) {
    return vc.remoteUrl;
  }
  if (detectedRemoteCache.has(desc.id)) {
    return detectedRemoteCache.get(desc.id) ?? null;
  }
  // Avoid spawning git/jj against unrelated home directories during Vitest unless a real path is set.
  if (process.env.VITEST === 'true' && !(desc.path && (await pathExists(desc.path)))) {
    return null;
  }
  try {
    const repoPath = await resolveVaultRepoPath(desc);
    const adapter =
      desc.kind === 'gopass'
        ? new GitSyncAdapter()
        : await createVcsSyncAdapter({
            repoPath,
            preferredVcs: desc.vcs,
            sshKeyPath: getVaultSshKeyPath(vc),
          });
    const detected = (await adapter.getRemote?.(repoPath)) ?? null;
    detectedRemoteCache.set(desc.id, detected);
    return detected;
  } catch {
    detectedRemoteCache.set(desc.id, null);
    return null;
  }
}

async function detectVaultKindFromDirectory(
  dirPath: string
): Promise<{ kind: VaultKind; empty: boolean }> {
  const [hasVaultJson, hasIndexAge, hasAgeRecipients, hasGpgId] = await Promise.all([
    pathExists(path.join(dirPath, 'vault.json')),
    pathExists(path.join(dirPath, 'index.age')),
    pathExists(path.join(dirPath, AGE_RECIPIENTS_FILENAME)),
    pathExists(path.join(dirPath, '.gpg-id')),
  ]);
  if (hasVaultJson && hasIndexAge) {
    return { kind: 'void-native', empty: false };
  }
  if (hasAgeRecipients) {
    return { kind: 'age-git', empty: false };
  }
  if (hasGpgId) {
    return { kind: 'gopass', empty: false };
  }

  let hasAgeFile = false;
  let hasGpgFile = false;
  let hasNonVcsEntry = false;

  const scan = async (dir: string, depth: number): Promise<void> => {
    if (depth > 4 || (hasAgeFile && hasGpgFile)) return;
    let entries;
    try {
      entries = await fsPromises.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const name = entry.name;
      if (name === '.git' || name === '.jj') continue;
      hasNonVcsEntry = true;
      if (entry.isDirectory()) {
        await scan(path.join(dir, name), depth + 1);
      } else if (entry.isFile()) {
        if (name.endsWith('.age')) hasAgeFile = true;
        if (name.endsWith('.gpg')) hasGpgFile = true;
      }
    }
  };
  await scan(dirPath, 0);

  if (hasAgeFile) {
    return { kind: 'age-git', empty: false };
  }
  if (hasGpgFile) {
    return { kind: 'gopass', empty: false };
  }
  return { kind: 'void-native', empty: !hasNonVcsEntry };
}

function registerConfiguredVaults(config: AppConfig, options: { reset?: boolean } = {}) {
  if (!config || typeof migrateLegacyGopassConfig !== 'function') {
    return;
  }
  if (options.reset) {
    for (const existing of vaultRegistry.listVaults()) {
      if (existing.kind === 'gopass' && !existing.readOnly) {
        vaultRegistry.unregister(existing.id);
      }
    }
  }
  const vaultConfigs = migrateLegacyGopassConfig(config);
  for (const vc of vaultConfigs) {
    if (vaultRegistry.has(vc.id)) {
      continue;
    }
    try {
      const backend = createVaultBackendFromConfig(vc);
      vaultRegistry.register(backend, {
        alias: vc.alias,
        isDefault: vc.isDefault,
        readOnly: vc.readOnly,
        vcs: vc.vcs,
        path: vc.path || undefined,
        needsRotation: vc.needsRotation,
        identityFileNames: getIdentityFileNames(vc),
        remoteUrl: vc.remoteUrl,
        sshAuthMode: vc.sshAuthMode,
      });
    } catch (err) {
      console.error(`Failed to register vault '${vc.id}' (${vc.kind}):`, err);
    }
  }
}

function execReadOnlyText(binary: string, args: string[], timeoutMs = 5000): Promise<string | null> {
  if (typeof execFile !== 'function') {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      execFile(binary, args, { windowsHide: true, timeout: timeoutMs, encoding: 'utf8' }, (err, stdout) => {
        if (err) {
          resolve(null);
          return;
        }
        resolve(typeof stdout === 'string' ? stdout : '');
      });
    } catch {
      resolve(null);
    }
  });
}

function parseRecipientStrings(rawRecipients: string[] = []): RecipientInfo[] {
  const parsed: RecipientInfo[] = [];
  const seen = new Set<string>();
  for (const raw of rawRecipients) {
    const r = parseAgeRecipient(raw);
    if (!r) {
      throw new Error(`Invalid age recipient: "${raw}"`);
    }
    if (!seen.has(r.id)) {
      seen.add(r.id);
      parsed.push(r);
    }
  }
  return parsed;
}

async function getVcsCapabilities(): Promise<VcsCapabilities> {
  await refreshProcessPath();
  const [jjInstalled, ageBinary, plugins, gpgCheck, gopassVersion] = await Promise.all([
    isJjInstalled().catch(() => false),
    sharedAgeCryptoProvider.detectBinary(true).catch(() => ({ available: false, supportsPQ: false } as const)),
    detectAgePlugins().catch(() => []),
    openPgpCryptoProvider.checkGpg().catch(() => ({ available: false, publicKeyCount: 0, secretKeyCount: 0 })),
    execReadOnlyText(currentConfig?.gopass_core?.executable_path || 'gopass', ['--version']),
  ]);

  return {
    jjInstalled,
    defaultVcs: jjInstalled ? 'jj' : 'git',
    ageAvailable: ageBinary.available,
    ...('binary' in ageBinary && ageBinary.binary ? { ageBinary: ageBinary.binary } : {}),
    ...('version' in ageBinary && ageBinary.version ? { ageVersion: ageBinary.version } : {}),
    ageSupportsPQ: ageBinary.supportsPQ,
    gopassAvailable: gopassVersion !== null,
    gpgAvailable: gpgCheck.available,
    plugins,
  };
}

function findVaultDescriptor(vaultId: string): VaultDescriptor | undefined {
  return vaultRegistry.listVaults().find((v) => v.id === vaultId);
}

async function updateVoidNativeRecipients(
  repoPath: string,
  updater: (current: RecipientInfo[]) => RecipientInfo[]
): Promise<RecipientInfo[]> {
  const headerPath = path.join(repoPath, 'vault.json');
  let header: {
    format: typeof VOID_NATIVE_FORMAT;
    version: typeof VOID_NATIVE_VERSION;
    cryptoSuite: string;
    recipients: Array<{
      id: string;
      kind: RecipientInfo['kind'];
      isPostQuantum?: boolean;
      isHardwareBacked?: boolean;
    }>;
    createdAt: number;
  };
  try {
    const raw = await fsPromises.readFile(headerPath, 'utf8');
    header = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Failed to read vault.json at ${headerPath}: ${err instanceof Error ? err.message : String(err)}`);
  }

  const currentRecipients: RecipientInfo[] = Array.isArray(header.recipients)
    ? header.recipients.map((r) => ({
        id: r.id,
        kind: r.kind,
        ...(r.isPostQuantum !== undefined ? { isPostQuantum: r.isPostQuantum } : {}),
        ...(r.isHardwareBacked !== undefined ? { isHardwareBacked: r.isHardwareBacked } : {}),
      }))
    : [];

  const nextRecipients = updater(currentRecipients);
  if (nextRecipients.length === 0) {
    throw new Error('Cannot remove the last remaining recipient from a vault (lockout protection).');
  }

  header.recipients = nextRecipients.map((r) => ({
    id: r.id,
    kind: r.kind,
    ...(r.isPostQuantum !== undefined ? { isPostQuantum: r.isPostQuantum } : {}),
    ...(r.isHardwareBacked !== undefined ? { isHardwareBacked: r.isHardwareBacked } : {}),
  }));

  const tmpPath = `${headerPath}.tmp`;
  await fsPromises.writeFile(tmpPath, `${JSON.stringify(header, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  await fsPromises.rename(tmpPath, headerPath);
  return nextRecipients;
}

function broadcastVoidDropsChanged() {
  if (dashboardWindow && !dashboardWindow.isDestroyed()) {
    dashboardWindow.webContents.send('void-drop:changed', voidDropRamStore.list());
  }
}

function purgeVolatileVoidDrops() {
  const cleared = voidDropRamStore.clearAll();
  if (cleared > 0) {
    broadcastVoidDropsChanged();
  }
}

function broadcastUpdateStatus(status: UpdateStatus) {
  const targets = [splashWindow, dashboardWindow];
  for (const win of targets) {
    if (win && !win.isDestroyed()) {
      win.webContents.send('gopass:update:status', status);
      if (typeof status.progress === 'number') {
        win.webContents.send('gopass:update:progress', { progress: status.progress });
      }
    }
  }
}

voidUpdater.onStatusChange((status) => {
  broadcastUpdateStatus(status);
});

const isPinentryOnly = process.argv.includes('--pinentry-only');
const gatekeeperEndpointArg =
  process.argv.find(a => a.startsWith('--gatekeeper-endpoint='))?.slice('--gatekeeper-endpoint='.length) || '';
let pinentryIdleTimer: NodeJS.Timeout | null = null;

// Isolate dev Chromium userData so `npx electron .` can run alongside an installed Void in the tray
// without colliding on %APPDATA%\void-desktop cache locks.
if (!app.isPackaged && !isPinentryOnly && process.env.E2E_TEST !== 'true' && process.env.VITEST !== 'true') {
  if (typeof app.getPath === 'function' && typeof app.setPath === 'function') {
    app.setPath('userData', path.join(app.getPath('appData'), 'void-desktop-dev'));
  }
}

// Enforce a single running instance so multiple tray copies cannot coexist.
let hasSingleInstanceLock = true;
if (!isPinentryOnly && process.env.E2E_TEST !== 'true' && process.env.VITEST !== 'true') {
  const gotTheLock = typeof app.requestSingleInstanceLock === 'function'
    ? app.requestSingleInstanceLock()
    : true;
  if (!gotTheLock) {
    hasSingleInstanceLock = false;
    app.quit();
  } else {
    app.on('second-instance', () => {
      showDashboard();
    });
  }
}

function getAppIconPath(mode: string, type: 'tray' | 'window'): string {
  const isDark = mode === 'dark' || (mode === 'system' && nativeTheme.shouldUseDarkColors);
  const iconName =
    process.platform === 'win32' && type === 'window'
      ? 'icon.ico'
      : `${isDark ? 'dark' : 'light'}${type === 'tray' ? '_16.png' : '_256.png'}`;

  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'assets', iconName);
  } else {
    return path.resolve(__dirname, '../../src/assets', iconName);
  }
}

function updateAppIcons() {
  const trayIconPath = getAppIconPath(currentConfig.theme.mode, 'tray');
  const winIconPath = getAppIconPath(currentConfig.theme.mode, 'window');

  if (tray) {
    tray.setImage(nativeImage.createFromPath(trayIconPath));
  }
  if (dashboardWindow && !dashboardWindow.isDestroyed()) {
    dashboardWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
    quickAccessWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (quickCreateWindow && !quickCreateWindow.isDestroyed()) {
    quickCreateWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (pwgenWindow && !pwgenWindow.isDestroyed()) {
    pwgenWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (pinentryWindow && !pinentryWindow.isDestroyed()) {
    pinentryWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.setIcon(nativeImage.createFromPath(winIconPath));
  }
}

function updateContentProtection() {
  const isE2E = process.env.E2E_TEST === 'true';
  const protect = isE2E ? false : !(currentConfig?.developer?.enabled && currentConfig?.developer?.enable_screenshots);
  if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
    quickAccessWindow.setContentProtection(protect);
  }
  if (quickCreateWindow && !quickCreateWindow.isDestroyed()) {
    quickCreateWindow.setContentProtection(protect);
  }
  if (dashboardWindow && !dashboardWindow.isDestroyed()) {
    dashboardWindow.setContentProtection(protect);
  }
  if (pwgenWindow && !pwgenWindow.isDestroyed()) {
    pwgenWindow.setContentProtection(protect);
  }
  if (pinentryWindow && !pinentryWindow.isDestroyed()) {
    // Gatekeeper always enforces screen-capture protection unconditionally.
    pinentryWindow.setContentProtection(true);
  }
  if (firewallInterceptWindow && !firewallInterceptWindow.isDestroyed()) {
    // Firewall Intercept window always enforces screen-capture protection unconditionally.
    firewallInterceptWindow.setContentProtection(true);
  }
}

function checkDevServer(): Promise<boolean> {
  return new Promise((resolve) => {
    const request = net.request({
      method: 'GET',
      protocol: 'http:',
      hostname: 'localhost',
      port: 5173,
      path: '/'
    });
    
    let resolved = false;
    const timer = setTimeout(() => {
      if (!resolved) {
        resolved = true;
        request.abort();
        resolve(false);
      }
    }, 200);

    request.on('response', () => {
      if (!resolved) {
        resolved = true;
        clearTimeout(timer);
        resolve(true);
      }
    });
    
    request.on('error', () => {
      if (!resolved) {
        resolved = true;
        clearTimeout(timer);
        resolve(false);
      }
    });
    
    request.end();
  });
}

function createTray() {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'tray');
  const icon = nativeImage.createFromPath(iconPath);
  tray = new Tray(icon);
  
  const contextMenu = Menu.buildFromTemplate([
    { label: 'Quick Access', click: () => toggleQuickAccess() },
    { label: 'Quick Create', click: () => showQuickCreate() },
    { label: 'Dashboard', click: () => showDashboard() },
    { type: 'separator' },
    { label: 'Quit', click: () => quitApp() }
  ]);

  tray.setToolTip('Void');
  tray.setContextMenu(contextMenu);
  tray.on('double-click', () => {
    showDashboard();
  });
}

function getAllowedAppIndexPath(): string {
  return path.resolve(__dirname, '../../dist/index.html');
}

function applyWindowSecurityGuards(win: BrowserWindow, useDevServer: boolean) {
  attachWindowNavigationGuards(win, {
    isDev: useDevServer && !app.isPackaged,
    allowedFilePath: getAllowedAppIndexPath(),
  });
}

function createQuickAccessWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  quickAccessWindow = new BrowserWindow({
    width: 600,
    height: 450,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: true,
    transparent: true,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(quickAccessWindow, useDevServer);

  // Enable Screen Capture Block (Window Occlusion)
  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/quick-access';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/quick-access`;

  if (useDevServer && !app.isPackaged) {
    quickAccessWindow.loadURL(devServerUrl);
  } else {
    quickAccessWindow.loadURL(localFilePath);
  }

  quickAccessWindow.on('blur', () => {
    if (
      currentConfig.application.hide_on_blur &&
      !pendingGatekeeperResolve &&
      !hardwareTouchController.isHintVisible()
    ) {
      quickAccessWindow?.hide();
    }
  });
}

function createQuickCreateWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  quickCreateWindow = new BrowserWindow({
    width: 560,
    height: 385,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: false,
    transparent: true,
    title: 'Void — Quick Create',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(quickCreateWindow, useDevServer);
  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/quick-create';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/quick-create`;

  if (useDevServer && !app.isPackaged) {
    quickCreateWindow.loadURL(devServerUrl);
  } else {
    quickCreateWindow.loadURL(localFilePath);
  }

  // Intentionally persistent: do NOT hide on blur so users can click back to their browser.
  quickCreateWindow.on('close', (e) => {
    if (!(app as any).isQuitting && process.env.E2E_TEST !== 'true') {
      e.preventDefault();
      quickCreateWindow?.hide();
    }
    return false;
  });
}

function createDashboardWindow(useDevServer: boolean) {
  dashboardReady = false;
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  dashboardWindow = new BrowserWindow({
    width: 1422,
    height: 800,
    minWidth: 800,
    minHeight: 600,
    show: false,
    frame: false,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      backgroundThrottling: false
    }
  });

  applyWindowSecurityGuards(dashboardWindow, useDevServer);

  dashboardWindow.once('ready-to-show', () => {
    dashboardReady = true;
    if (pendingShowDashboard) {
      pendingShowDashboard = false;
      showDashboard();
    }
  });

  // Enable Screen Capture Block (Window Occlusion)
  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/dashboard';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/dashboard`;

  if (useDevServer && !app.isPackaged) {
    dashboardWindow.loadURL(devServerUrl);
  } else {
    dashboardWindow.loadURL(localFilePath);
  }

  // Prevent app from quitting on dashboard close, just hide it (except in E2E tests)
  dashboardWindow.on('close', (e) => {
    if (!(app as any).isQuitting && process.env.E2E_TEST !== 'true') {
      e.preventDefault();
      dashboardWindow?.hide();
    }
    return false;
  });
}

function createSplashWindow(useDevServer: boolean, isPreview = false): BrowserWindow {
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.show();
    splashWindow.focus();
    if (!splashReadyPromise) {
      splashReadyPromise = Promise.resolve();
    }
    return splashWindow;
  }

  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  const win = new BrowserWindow({
    width: 340,
    height: 380,
    frame: false,
    transparent: true,
    resizable: false,
    maximizable: false,
    minimizable: false,
    center: true,
    show: false,
    skipTaskbar: !isPreview,
    alwaysOnTop: isPreview,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  splashWindow = win;
  applyWindowSecurityGuards(win, useDevServer);

  let resolveReady!: () => void;
  let readySettled = false;
  let safetyTimer: NodeJS.Timeout | null = null;
  const markSplashReady = () => {
    if (readySettled) return;
    readySettled = true;
    if (safetyTimer) {
      clearTimeout(safetyTimer);
      safetyTimer = null;
    }
    resolveReady();
  };

  splashReadyPromise = new Promise<void>((resolve) => {
    resolveReady = resolve;
  });
  safetyTimer = setTimeout(markSplashReady, 2000);

  const devServerUrl = 'http://localhost:5173/#/splash';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/splash`;

  if (useDevServer && !app.isPackaged) {
    win.loadURL(devServerUrl);
  } else {
    win.loadURL(localFilePath);
  }

  win.once('ready-to-show', () => {
    if (splashWindow === win && !win.isDestroyed()) {
      win.show();
    }
    markSplashReady();
  });

  win.on('closed', () => {
    if (splashWindow === win) {
      splashWindow = null;
      splashReadyPromise = null;
    }
    markSplashReady();
  });

  return win;
}

function closeSplashWindow() {
  if (splashWindow && !splashWindow.isDestroyed()) {
    splashWindow.close();
  }
  splashWindow = null;
  splashReadyPromise = null;
}

async function prepareSplashForUpdateRestart() {
  const windowsToHide = [dashboardWindow, quickAccessWindow, quickCreateWindow, pwgenWindow];
  for (const win of windowsToHide) {
    if (win && !win.isDestroyed() && win.isVisible()) {
      win.hide();
    }
  }
  const useDevServer = await checkDevServer();
  createSplashWindow(useDevServer, true);
  if (splashReadyPromise) {
    await splashReadyPromise;
  }
}

function createPwgenWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  pwgenWindow = new BrowserWindow({
    width: 400,
    height: 268,
    frame: false,
    resizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: true,
    transparent: true,
    title: 'Void',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(pwgenWindow, useDevServer);
  updateContentProtection();

  const devServerUrl = 'http://localhost:5173/#/pwgen';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/pwgen`;

  if (useDevServer && !app.isPackaged) {
    pwgenWindow.loadURL(devServerUrl);
  } else {
    pwgenWindow.loadURL(localFilePath);
  }

  pwgenWindow.on('blur', () => {
    pwgenWindow?.hide();
  });
}

const GATEKEEPER_WINDOW_WIDTH = 460;
const GATEKEEPER_DEFAULT_HEIGHT = 360;
const GATEKEEPER_MIN_HEIGHT = 180;
const GATEKEEPER_MAX_HEIGHT_FALLBACK = 760;

function generateGatekeeperPromptId(prefix: string): string {
  try {
    if (typeof randomUUID === 'function') {
      return `${prefix}-${randomUUID()}`;
    }
  } catch {
    // Fallback below
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

function clearActiveGatekeeperState() {
  if (activeGatekeeperAbortCleanup) {
    const cleanup = activeGatekeeperAbortCleanup;
    activeGatekeeperAbortCleanup = null;
    cleanup();
  }
  activeGatekeeperRequest = null;
  activePinentryRequest = null;
}

function resolveActiveGatekeeperPrompt(response: GatekeeperPromptResponse) {
  const resolve = pendingGatekeeperResolve;
  const reqSnapshot = activeGatekeeperRequest;
  const activeId = reqSnapshot?.id;
  pendingGatekeeperResolve = null;
  clearActiveGatekeeperState();
  setTouchAttentionFlash(false);
  if (pinentryWindow && !pinentryWindow.isDestroyed()) {
    pinentryWindow.hide();
  }
  hardwareTouchController.onInteractivePromptEnd({
    mode: reqSnapshot?.mode,
    legacyAction: reqSnapshot?.mode === 'legacy-pin' ? reqSnapshot.payload.action : undefined,
    ok: Boolean(response.ok),
  });
  if (reqSnapshot) {
    const decision: AuditDecision =
      response.decision === 'approved_once'
        ? 'approved_once'
        : response.decision === 'approved' || response.decision === 'approved_ttl' || response.ok
          ? 'approved'
          : response.decision === 'timeout'
            ? 'timeout'
            : response.decision === 'denied' || response.decision === 'cancelled'
              ? 'denied'
              : 'error';
    const caller = reqSnapshot.caller
      ? {
          id: reqSnapshot.caller.processName || reqSnapshot.caller.executablePath || `pid:${reqSnapshot.caller.pid}`,
          pid: reqSnapshot.caller.pid,
          ...(reqSnapshot.caller.executablePath ? { executablePath: reqSnapshot.caller.executablePath } : {}),
          verified: reqSnapshot.caller.verified,
        }
      : { id: reqSnapshot.mode === 'legacy-pin' ? 'pinentry-void' : 'void-ui', verified: true };
    const targetHandle =
      reqSnapshot.mode === 'agent-consent'
        ? reqSnapshot.payload.targetHandle
        : reqSnapshot.mode === 'legacy-pin'
          ? `pinentry://${reqSnapshot.payload.action}`
          : reqSnapshot.mode === 'age-plugin'
            ? `age-plugin://${reqSnapshot.payload.plugin}/${reqSnapshot.payload.kind}`
            : reqSnapshot.mode === 'biometric'
              ? `biometric://${reqSnapshot.payload.vaultId || reqSnapshot.payload.mechanism}`
              : `hardware-touch://${reqSnapshot.payload.mechanism}`;
    recordAuditEvent({
      eventType: reqSnapshot.mode === 'agent-consent' ? 'broker_request' : 'gatekeeper_prompt',
      caller,
      targetHandle,
      decision,
      touchVerified: Boolean(response.touchVerified),
      metadata: {
        mode: reqSnapshot.mode,
        ...(response.errorCode !== undefined ? { errorCode: response.errorCode } : {}),
      },
    });
  }
  if (resolve) {
    resolve({
      ...response,
      ...(response.id ? {} : activeId ? { id: activeId } : {}),
    });
  }
  resetPinentryIdleTimer();
}

function dismissGatekeeperPrompt(promptId?: string) {
  if (pinentryWindow && !pinentryWindow.isDestroyed()) {
    pinentryWindow.webContents.send('gatekeeper:dismiss', { id: promptId });
  }
  if (!activeGatekeeperRequest) {
    return;
  }
  if (promptId && activeGatekeeperRequest.id !== promptId) {
    return;
  }
  resolveActiveGatekeeperPrompt({
    id: activeGatekeeperRequest.id,
    ok: false,
    decision: 'cancelled',
    errorCode: 83886179,
    errorMessage: 'Operation cancelled',
  });
}

function createGatekeeperWindow(useDevServer: boolean) {
  const iconPath = getAppIconPath(currentConfig.theme.mode, 'window');
  pinentryWindow = new BrowserWindow({
    width: GATEKEEPER_WINDOW_WIDTH,
    height: GATEKEEPER_DEFAULT_HEIGHT,
    frame: false,
    resizable: false,
    minimizable: false,
    maximizable: false,
    alwaysOnTop: true,
    show: false,
    skipTaskbar: false,
    transparent: true,
    title: 'Void Gatekeeper',
    icon: nativeImage.createFromPath(iconPath),
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    }
  });

  applyWindowSecurityGuards(pinentryWindow, useDevServer);
  updateContentProtection();
  // Enforce screen-capture protection unconditionally on Gatekeeper window.
  pinentryWindow.setContentProtection(true);

  const devServerUrl = 'http://localhost:5173/#/gatekeeper';
  const localFilePath = `file://${path.resolve(__dirname, '../../dist/index.html')}#/gatekeeper`;

  if (useDevServer && !app.isPackaged) {
    pinentryWindow.loadURL(devServerUrl);
  } else {
    pinentryWindow.loadURL(localFilePath);
  }

  pinentryWindow.on('close', (e) => {
    if (pendingGatekeeperResolve) {
      resolveActiveGatekeeperPrompt({
        ok: false,
        decision: 'cancelled',
        errorCode: 83886179,
        errorMessage: 'Operation cancelled',
      });
    }
    if (!(app as any).isQuitting && !isPinentryOnly && process.env.E2E_TEST !== 'true') {
      e.preventDefault();
      pinentryWindow?.hide();
    }
    return false;
  });
}

function centerWindowOnCursorDisplay(win: BrowserWindow) {
  try {
    const cursor = screen.getCursorScreenPoint();
    const display = screen.getDisplayNearestPoint(cursor);
    const { x, y, width, height } = display.workArea;
    const bounds = win.getBounds();
    const posX = Math.round(x + (width - bounds.width) / 2);
    const posY = Math.round(y + (height - bounds.height) / 2);
    win.setPosition(posX, posY);
  } catch {
    win.center();
  }
}

function resizeGatekeeperWindow(height: number) {
  if (!pinentryWindow || pinentryWindow.isDestroyed()) return;
  if (!Number.isFinite(height)) return;

  const bounds = pinentryWindow.getBounds();
  let workArea: Electron.Rectangle | null = null;
  try {
    const display =
      typeof screen.getDisplayMatching === 'function'
        ? screen.getDisplayMatching(bounds)
        : screen.getDisplayNearestPoint({ x: bounds.x, y: bounds.y });
    workArea = display?.workArea ?? null;
  } catch {
    workArea = null;
  }

  const maxHeight = workArea
    ? Math.max(GATEKEEPER_DEFAULT_HEIGHT, workArea.height - 40)
    : GATEKEEPER_MAX_HEIGHT_FALLBACK;
  const clamped = Math.max(GATEKEEPER_MIN_HEIGHT, Math.min(maxHeight, Math.round(height)));

  if (bounds.height !== clamped) {
    let nextY = Math.round(bounds.y - (clamped - bounds.height) / 2);
    if (workArea) {
      const minY = workArea.y;
      const maxY = Math.max(minY, workArea.y + workArea.height - clamped);
      nextY = Math.max(minY, Math.min(maxY, nextY));
    }
    pinentryWindow.setResizable(true);
    pinentryWindow.setBounds({
      x: bounds.x,
      y: nextY,
      width: GATEKEEPER_WINDOW_WIDTH,
      height: clamped,
    });
    pinentryWindow.setResizable(false);
  }
}

async function showGatekeeperPrompt(
  req: GatekeeperPromptRequest,
  signal?: AbortSignal
): Promise<GatekeeperPromptResponse> {
  if (signal?.aborted) {
    return {
      id: req.id,
      ok: false,
      decision: 'cancelled',
      errorCode: 83886179,
      errorMessage: 'Operation cancelled',
    };
  }

  hardwareTouchController.onInteractivePromptStart();
  activeTouchHintPromptId = null;

  if (pinentryIdleTimer) {
    clearTimeout(pinentryIdleTimer);
    pinentryIdleTimer = null;
  }

  if (!pinentryWindow || pinentryWindow.isDestroyed()) {
    const useDevServer = await checkDevServer();
    createGatekeeperWindow(useDevServer);
  }

  const win = pinentryWindow!;
  // Ensure screen-capture protection stays enforced on every prompt reveal.
  win.setContentProtection(true);

  if (pendingGatekeeperResolve) {
    resolveActiveGatekeeperPrompt({
      ok: false,
      decision: 'cancelled',
      errorCode: 83886179,
      errorMessage: 'Superseded by a new prompt',
    });
  }

  activeGatekeeperRequest = req;
  activePinentryRequest = req.mode === 'legacy-pin' ? req.payload : null;

  return new Promise<GatekeeperPromptResponse>((resolve) => {
    pendingGatekeeperResolve = resolve;

    const cleanupFns: Array<() => void> = [];
    if (signal) {
      const onAbort = () => {
        dismissGatekeeperPrompt(req.id);
      };
      signal.addEventListener('abort', onAbort, { once: true });
      cleanupFns.push(() => signal.removeEventListener('abort', onAbort));
    }

    if (req.timeoutMs && req.timeoutMs > 0) {
      const timer = setTimeout(() => {
        if (activeGatekeeperRequest?.id === req.id) {
          if (!win.isDestroyed()) {
            win.webContents.send('gatekeeper:dismiss', { id: req.id });
          }
          resolveActiveGatekeeperPrompt({
            id: req.id,
            ok: false,
            decision: 'timeout',
            errorCode: 83886179,
            errorMessage: 'Prompt timed out',
          });
        }
      }, req.timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }
      cleanupFns.push(() => clearTimeout(timer));
    }

    activeGatekeeperAbortCleanup = () => {
      for (const fn of cleanupFns) {
        fn();
      }
    };

    const deliver = () => {
      if (win.isDestroyed() || activeGatekeeperRequest?.id !== req.id) return;
      centerWindowOnCursorDisplay(win);
      win.webContents.send('gatekeeper:prompt', req);
      if (req.mode === 'legacy-pin') {
        win.webContents.send('pinentry:prompt', req.payload);
      }

      // Focus-stealing safeguard: agent-consent cards never hijack active keyboard focus.
      if (req.mode === 'agent-consent') {
        if (typeof win.showInactive === 'function') {
          win.showInactive();
        } else {
          win.show();
        }
      } else {
        win.show();
        win.focus();
      }

      try {
        win.setAlwaysOnTop(true, 'screen-saver');
      } catch {
        win.setAlwaysOnTop(true);
      }
      if (typeof win.moveTop === 'function') {
        win.moveTop();
      }
      if (req.mode === 'age-plugin' && req.payload.kind === 'touch') {
        setTouchAttentionFlash(true);
      }
    };

    if (win.webContents.isLoading && win.webContents.isLoading()) {
      win.webContents.once('did-finish-load', deliver);
    } else {
      deliver();
    }
  });
}

async function showLegacyPinentryPrompt(
  req: PinentryRequest,
  caller?: CallerAttribution
): Promise<PinentryResponse> {
  const { caller: embeddedCaller, ...payload } = req;
  const resolvedCaller = caller ?? embeddedCaller;
  const response = await showGatekeeperPrompt({
    id: generateGatekeeperPromptId('pin'),
    mode: 'legacy-pin',
    ...(resolvedCaller ? { caller: resolvedCaller } : {}),
    payload,
  });
  return {
    ok: response.ok,
    ...(response.pin !== undefined ? { pin: response.pin } : {}),
    ...(response.errorCode !== undefined ? { errorCode: response.errorCode } : {}),
    ...(response.errorMessage !== undefined ? { errorMessage: response.errorMessage } : {}),
  };
}

function resetPinentryIdleTimer() {
  if (!isPinentryOnly) return;
  if (pinentryIdleTimer) {
    clearTimeout(pinentryIdleTimer);
  }
  pinentryIdleTimer = setTimeout(() => {
    if (!pendingGatekeeperResolve) {
      quitApp();
    }
  }, 5 * 60 * 1000);
}

function togglePwgen() {
  if (!pwgenWindow) return;

  if (pwgenWindow.isVisible()) {
    pwgenWindow.hide();
  } else {
    pwgenWindow.center();
    pwgenWindow.show();
    pwgenWindow.focus();
    pwgenWindow.webContents.send('pwgen:show');
  }
}

function toggleQuickAccess() {
  if (!quickAccessWindow) return;

  if (quickAccessWindow.isVisible()) {
    quickAccessWindow.hide();
  } else {
    quickAccessWindow.center();
    quickAccessWindow.show();
    quickAccessWindow.focus();
    quickAccessWindow.webContents.send('quick-access:show');
  }
}

function showQuickCreate(draft?: QuickCreateDraft) {
  if (quickAccessWindow && !quickAccessWindow.isDestroyed() && quickAccessWindow.isVisible()) {
    quickAccessWindow.hide();
  }
  if (!quickCreateWindow || quickCreateWindow.isDestroyed()) return;

  pendingQuickCreateDraft = draft || {};
  const win = quickCreateWindow;

  const deliver = () => {
    if (win.isDestroyed()) return;
    centerWindowOnCursorDisplay(win);
    win.webContents.send('quick-create:show', pendingQuickCreateDraft);
    win.show();
    win.focus();
  };

  if (win.webContents.isLoading && win.webContents.isLoading()) {
    win.webContents.once('did-finish-load', deliver);
  } else {
    deliver();
  }
}

function showDashboard(action?: DashboardAction) {
  if (action) {
    pendingDashboardAction = action;
  }
  if (!dashboardWindow || dashboardWindow.isDestroyed()) return;
  if (!dashboardReady && process.env.VITEST !== 'true' && process.env.E2E_TEST !== 'true') {
    pendingShowDashboard = true;
    return;
  }
  if (dashboardWindow.isMinimized()) {
    dashboardWindow.restore();
  }
  dashboardWindow.show();
  if (typeof dashboardWindow.moveTop === 'function') {
    dashboardWindow.moveTop();
  }
  dashboardWindow.focus();
  if (process.platform === 'darwin' && typeof app.focus === 'function') {
    app.focus({ steal: true });
  }
  // Force window to foreground (bypasses OS focus-stealing prevention during silent updater relaunches)
  dashboardWindow.setAlwaysOnTop(true);
  dashboardWindow.setAlwaysOnTop(false);

  if (pendingDashboardAction) {
    const actionToSend = pendingDashboardAction;
    pendingDashboardAction = null;
    dashboardWindow.webContents.send('dashboard:action', actionToSend);
  }
}

function registerGlobalShortcut() {
  globalShortcut.unregisterAll();
  const shortcut = currentConfig.application.global_hotkey;
  try {
    globalShortcut.register(shortcut, () => {
      toggleQuickAccess();
    });
  } catch (err) {
    console.error(`Failed to register global shortcut: ${shortcut}`, err);
  }

  const pwgenShortcut = currentConfig.application.global_pwgen_hotkey;
  try {
    if (pwgenShortcut) {
      globalShortcut.register(pwgenShortcut, () => {
        togglePwgen();
      });
    }
  } catch (err) {
    console.error(`Failed to register global pwgen shortcut: ${pwgenShortcut}`, err);
  }
}

function quitApp() {
  (app as any).isQuitting = true;
  globalShortcut.unregisterAll();
  voidUpdater.applyUpdateOnQuitIfPending();
  app.quit();
}

function applyLoginSettings(config: AppConfig) {
  try {
    if (app.isPackaged) {
      app.setLoginItemSettings({
        openAtLogin: config.application.start_at_login,
        path: resolveStableExePath(app.getPath('exe')),
      });
    }
  } catch (err) {
    console.error('Failed to set login item settings:', err);
  }
}

// Binds IPC signals
const clipboardSecurity = new ClipboardSecurityManager(clipboard);

function getClipboardPurgeDelaySeconds(): number {
  return currentConfig?.application?.clipboard_purge_delay_seconds || 30;
}

function handleSecurityLockOrSuspend() {
  clipboardSecurity.purgeIfOwned();
  leaseManager.purgeAll();
  aiOrchestrator.clearVolatileState();
  docQaService.purgeAll();
  ingestionService.purgeAll();
  semanticIndexManager.purge();
  pasteGuard.purge();
  firewallInterceptController?.clear();
  dropPreflightScanner.purge();
  vaultRegistry.purgeAllVolatileState();
  if (firewallInterceptWindow && !firewallInterceptWindow.isDestroyed() && firewallInterceptWindow.isVisible()) {
    firewallInterceptWindow.hide();
  }
  if (quickAccessWindow && !quickAccessWindow.isDestroyed() && quickAccessWindow.isVisible()) {
    quickAccessWindow.hide();
  }
  if (pwgenWindow && !pwgenWindow.isDestroyed() && pwgenWindow.isVisible()) {
    pwgenWindow.hide();
  }
  const windowsToPurge = [quickAccessWindow, dashboardWindow, quickCreateWindow, pwgenWindow];
  for (const win of windowsToPurge) {
    if (win && !win.isDestroyed()) {
      win.webContents.send('security:purge-volatile-state');
    }
  }
}

const VALID_ENTRY_TYPES = new Set<string>(['login', 'note', 'binary', 'api_credential', 'key']);

function isTrustedRendererFrameUrl(rawUrl: string | undefined): boolean {
  if (!rawUrl) return true;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'file:') {
      return true;
    }
    if (
      !app.isPackaged &&
      (parsed.origin === 'http://localhost:5173' || parsed.origin === 'http://127.0.0.1:5173')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function buildRendererAccessContext(event?: Electron.IpcMainInvokeEvent): AccessContext {
  if (!event?.sender) {
    return { caller: 'unknown', userInitiated: false };
  }
  const win = BrowserWindow.fromWebContents(event.sender);
  let caller: string = 'unknown';
  if (win && win === dashboardWindow) {
    caller = 'dashboard';
  } else if (win && win === quickAccessWindow) {
    caller = 'quick-access';
  } else if (win && win === quickCreateWindow) {
    caller = 'quick-create';
  } else if (win && win === pwgenWindow) {
    caller = 'pwgen';
  } else if (win && win === pinentryWindow) {
    caller = 'gatekeeper';
  } else if (win && win === firewallInterceptWindow) {
    caller = 'firewall-intercept';
  }
  const frameTrusted = isTrustedRendererFrameUrl(event.senderFrame?.url);
  return {
    caller,
    userInitiated: caller !== 'unknown' && frameTrusted,
  };
}

function assertNonEmptyString(value: unknown, label: string): asserts value is string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Invalid ${label}: expected non-empty string.`);
  }
}

function assertOptionalString(value: unknown, label: string): asserts value is string | undefined {
  if (value !== undefined && typeof value !== 'string') {
    throw new Error(`Invalid ${label}: expected string or undefined.`);
  }
}

function assertValidVaultEntry(value: unknown): asserts value is VaultEntry {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Invalid vault entry: expected plain object.');
  }
  const record = value as Record<string, unknown>;
  assertNonEmptyString(record.id, 'entry.id');
  assertNonEmptyString(record.path, 'entry.path');
  if (typeof record.type !== 'string' || !VALID_ENTRY_TYPES.has(record.type)) {
    throw new Error(`Invalid entry.type: ${String(record.type)}`);
  }
}

function setupIpcHandlers() {
  ipcMain.handle('gopass:list', async () => {
    return listSecrets();
  });

  ipcMain.handle('gopass:show', async (event, secretPath: string) => {
    const ctx = buildRendererAccessContext(event);
    try {
      const tracked = await withGpgDecryptTracking(secretPath, () => showSecret(secretPath));
      recordAuditEvent({
        eventType: 'vault_read',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://gopass/${secretPath}`,
        decision: 'approved',
        touchVerified: tracked.hardwareTouchVerified,
        metadata: {
          operation: 'legacy_show',
          vaultId: 'gopass',
          ...(tracked.hardwareTouchVerified
            ? { touchSource: 'yubikey-openpgp', touchPolicy: tracked.touchPolicy }
            : {}),
        },
      });
      return tracked.value;
    } catch (err) {
      recordAuditEvent({
        eventType: err instanceof PolicyViolationError ? 'policy_deny' : 'vault_read',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://gopass/${secretPath}`,
        decision: err instanceof PolicyViolationError ? 'denied' : 'error',
        touchVerified: false,
        metadata: { operation: 'legacy_show', vaultId: 'gopass' },
      });
      throw err;
    }
  });

  ipcMain.handle('gopass:insert', async (event, secretPath: string, password: string, metadata: Record<string, string>, rawBody: string, totpUri?: string) => {
    const ctx = buildRendererAccessContext(event);
    try {
      assertGopassStoreWritable(secretPath);
      await insertSecret(secretPath, password, metadata, rawBody, totpUri);
      recordAuditEvent({
        eventType: 'vault_write',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://gopass/${secretPath}`,
        decision: 'approved',
        touchVerified: false,
        metadata: { operation: 'legacy_insert', vaultId: 'gopass' },
      });
    } catch (err) {
      recordAuditEvent({
        eventType: err instanceof PolicyViolationError ? 'policy_deny' : 'vault_write',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://gopass/${secretPath}`,
        decision: err instanceof PolicyViolationError ? 'denied' : 'error',
        touchVerified: false,
        metadata: { operation: 'legacy_insert', vaultId: 'gopass' },
      });
      throw err;
    }
    // If auto_sync is enabled, trigger background sync
    if (currentConfig.gopass_core.auto_sync_on_write) {
      syncSecrets().catch(err => console.error('Sync failed:', err));
    }
  });

  ipcMain.handle('gopass:quick-create', async (_, secretPath: string, password: string, metadata: Record<string, string>, rawBody: string) => {
    assertGopassStoreWritable(secretPath);
    await insertSecret(secretPath, password, metadata, rawBody);
    if (dashboardWindow && !dashboardWindow.isDestroyed()) {
      dashboardWindow.webContents.send('gopass:secrets-changed', secretPath);
    }
    if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
      quickAccessWindow.webContents.send('gopass:secrets-changed', secretPath);
    }
    // Always sync after Quick Create / Instant Create regardless of auto_sync_on_write
    syncSecrets().catch(err => console.error('Sync after quick create failed:', err));
  });

  ipcMain.handle('gopass:delete', async (_, secretPath: string) => {
    assertGopassStoreWritable(secretPath);
    await deleteSecret(secretPath);
    if (currentConfig.gopass_core.auto_sync_on_write) {
      syncSecrets().catch(err => console.error('Sync failed:', err));
    }
  });

  ipcMain.handle('gopass:move', async (_, fromPath: string, toPath: string, force = false) => {
    assertNonEmptyString(fromPath, 'fromPath');
    assertNonEmptyString(toPath, 'toPath');
    assertGopassStoreWritable(fromPath);
    assertGopassStoreWritable(toPath);
    await moveSecret(fromPath, toPath, Boolean(force));
    if (dashboardWindow && !dashboardWindow.isDestroyed()) {
      dashboardWindow.webContents.send('gopass:secrets-changed', toPath);
    }
    if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
      quickAccessWindow.webContents.send('gopass:secrets-changed', toPath);
    }
    if (currentConfig.gopass_core.auto_sync_on_write) {
      syncSecrets().catch(err => console.error('Sync failed:', err));
    }
  });

  ipcMain.handle('gopass:move-batch', async (_, moves: MoveOperation[], force = false) => {
    if (!Array.isArray(moves)) {
      throw new Error('moves must be an array.');
    }
    for (const op of moves) {
      assertNonEmptyString(op?.from, 'move source');
      assertNonEmptyString(op?.to, 'move destination');
      assertGopassStoreWritable(op.from);
      assertGopassStoreWritable(op.to);
    }
    const result = await moveSecrets(moves, Boolean(force));
    if (result.moved.length > 0) {
      const lastTarget = result.moved[result.moved.length - 1].to;
      if (dashboardWindow && !dashboardWindow.isDestroyed()) {
        dashboardWindow.webContents.send('gopass:secrets-changed', lastTarget);
      }
      if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
        quickAccessWindow.webContents.send('gopass:secrets-changed', lastTarget);
      }
      if (currentConfig.gopass_core.auto_sync_on_write) {
        syncSecrets().catch(err => console.error('Sync failed:', err));
      }
    }
    return result;
  });

  ipcMain.handle('gopass:merge', async (event, payload: MergeSecretPayload) => {
    const ctx = buildRendererAccessContext(event);
    assertNonEmptyString(payload?.destinationPath, 'destinationPath');
    assertNonEmptyString(payload?.sourcePath, 'sourcePath');
    const destinationPath = payload.destinationPath.trim();
    const sourcePath = payload.sourcePath.trim();

    try {
      assertGopassStoreWritable(destinationPath);
      if (payload.deleteSource) {
        assertGopassStoreWritable(sourcePath);
      }
      const result = await mergeSecrets({
        ...payload,
        destinationPath,
        sourcePath,
      });
      recordAuditEvent({
        eventType: 'vault_write',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://gopass/${destinationPath}`,
        decision: 'approved',
        touchVerified: false,
        metadata: { operation: 'legacy_merge', vaultId: 'gopass', sourcePath, deletedSource: result.deletedSource },
      });
      if (dashboardWindow && !dashboardWindow.isDestroyed()) {
        dashboardWindow.webContents.send('gopass:secrets-changed', result.destinationPath);
      }
      if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
        quickAccessWindow.webContents.send('gopass:secrets-changed', result.destinationPath);
      }
      if (currentConfig.gopass_core.auto_sync_on_write) {
        syncSecrets().catch(err => console.error('Sync after merge failed:', err));
      }
      return result;
    } catch (err) {
      recordAuditEvent({
        eventType: err instanceof PolicyViolationError ? 'policy_deny' : 'vault_write',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://gopass/${destinationPath}`,
        decision: err instanceof PolicyViolationError ? 'denied' : 'error',
        touchVerified: false,
        metadata: { operation: 'legacy_merge', vaultId: 'gopass', sourcePath },
      });
      throw err;
    }
  });

  ipcMain.handle('gopass:sync', async () => {
    return syncSecrets();
  });

  ipcMain.handle('config:load', async () => {
    return currentConfig;
  });

  ipcMain.handle('config:save', async (_, config: AppConfig) => {
    const prevPinentryEnabled = currentConfig?.pinentry?.enabled;
    const prevPinentryLaunch = currentConfig?.pinentry?.launch_when_closed;
    const prevDefaultStore = currentConfig?.gopass_core?.default_store;
    const prevExecutablePath = currentConfig?.gopass_core?.executable_path;
    const gopassSettingsChanged =
      prevDefaultStore !== config.gopass_core?.default_store ||
      prevExecutablePath !== config.gopass_core?.executable_path;

    // Preserve authoritative vaults[] managed by vault:* IPCs so concurrent Settings saves
    // cannot drop newly created/mounted/migrated vaults or overwrite readOnly / needsRotation flags.
    const existingVaults = Array.isArray(currentConfig?.vaults) ? currentConfig.vaults : [];
    const nextVaults = existingVaults.length > 0 ? existingVaults : config.vaults;
    const sanitizedConfig: AppConfig = {
      ...config,
      ...(nextVaults !== undefined ? { vaults: nextVaults } : {}),
      void_drops: sanitizeVoidDropsForDisk(config.void_drops),
    };
    if (gopassSettingsChanged && existingVaults.length > 0) {
      // Reconcile default gopass vault entry while preserving non-gopass & read-only vaults.
      const preserved = existingVaults.filter((vc) => vc.kind !== 'gopass' || vc.readOnly === true);
      sanitizedConfig.vaults = preserved.length > 0 ? preserved : undefined;
    }
    currentConfig = sanitizedConfig;
    if (sanitizedConfig.gopass_core.executable_path) {
      setGopassPath(sanitizedConfig.gopass_core.executable_path);
    }
    saveConfig(sanitizedConfig);
    if (gopassSettingsChanged) {
      registerConfiguredVaults(sanitizedConfig, { reset: true });
    }
    voidDropRamStore.setStrictRamOnly(!!sanitizedConfig.void_drop_security?.strict_ram_only);
    registerGlobalShortcut();
    updateAppIcons();
    updateContentProtection();
    applyLoginSettings(sanitizedConfig);

    const pinentrySettingsChanged =
      prevPinentryEnabled !== sanitizedConfig.pinentry?.enabled ||
      prevPinentryLaunch !== sanitizedConfig.pinentry?.launch_when_closed;
    if (pinentrySettingsChanged && !process.env.VITEST && process.env.E2E_TEST !== 'true') {
      try {
        const result = await reconcilePinentry(currentConfig, {
          appVersion: app.getVersion(),
          isPackaged: app.isPackaged,
          resourcesPath: process.resourcesPath,
          appPath: app.getAppPath(),
        });
        if (result.configChanged) {
          saveConfig(currentConfig);
        }
      } catch (err) {
        console.error('Failed to reconcile pinentry settings:', err);
      }
    }

    // Broadcast config change to all windows
    quickAccessWindow?.webContents.send('config:changed', currentConfig);
    quickCreateWindow?.webContents.send('config:changed', currentConfig);
    pwgenWindow?.webContents.send('config:changed', currentConfig);
    dashboardWindow?.webContents.send('config:changed', currentConfig);
    pinentryWindow?.webContents.send('config:changed', currentConfig);
    if (splashWindow && !splashWindow.isDestroyed()) {
      splashWindow.webContents.send('config:changed', currentConfig);
    }
  });

  const buildVoidDropAuditMetadata = (record: Pick<VoidDropRecord, 'isFile' | 'maxAccess' | 'created' | 'expiresAt'>) => ({
    isFile: Boolean(record.isFile),
    maxAccess: Math.max(1, Number(record.maxAccess) || 1),
    ttlSeconds: Math.max(0, Math.round((Number(record.expiresAt) - Number(record.created)) / 1000)),
  });

  // Volatile RAM-only Void Drop store IPC handlers
  ipcMain.handle('void-drop:list', async () => {
    const now = Date.now();
    const expiredSnapshots = voidDropRamStore
      .list()
      .filter((d) => d.status !== 'consumed' && now >= d.expiresAt)
      .map((d) => ({
        sessionId: d.sessionId,
        isFile: d.isFile,
        maxAccess: d.maxAccess,
        created: d.created,
        expiresAt: d.expiresAt,
      }));
    const purged = voidDropRamStore.purgeExpired(now);
    if (purged.length > 0) {
      const purgedSet = new Set(purged);
      for (const snap of expiredSnapshots) {
        if (purgedSet.has(snap.sessionId)) {
          recordAuditEvent({
            eventType: 'void_drop_expire',
            decision: 'approved',
            caller: { id: 'void-drop', verified: true },
            targetHandle: `void-drop://${snap.sessionId}`,
            touchVerified: false,
            metadata: buildVoidDropAuditMetadata(snap),
          });
        }
      }
      broadcastVoidDropsChanged();
    }
    return voidDropRamStore.list();
  });

  ipcMain.handle('void-drop:upsert', async (_, record: VoidDropRecord, fileBytesBase64?: string) => {
    const isNew = !voidDropRamStore.get(record.sessionId);
    const stored = voidDropRamStore.upsert(record, fileBytesBase64);
    if (isNew) {
      recordAuditEvent({
        eventType: 'void_drop_create',
        decision: 'approved',
        caller: { id: 'void-drop', verified: true },
        targetHandle: `void-drop://${stored.sessionId}`,
        touchVerified: false,
        metadata: buildVoidDropAuditMetadata(stored),
      });
    }
    broadcastVoidDropsChanged();
    return stored;
  });

  ipcMain.handle('void-drop:update', async (_, sessionId: string, patch: Partial<VoidDropRecord>) => {
    const updated = voidDropRamStore.update(sessionId, patch);
    if (updated) {
      broadcastVoidDropsChanged();
    }
    return updated ?? null;
  });

  ipcMain.handle('void-drop:consume', async (_, sessionId: string) => {
    const result = voidDropRamStore.consume(sessionId);
    if (result) {
      recordAuditEvent({
        eventType: 'void_drop_consume',
        decision: 'approved',
        caller: { id: 'void-drop', verified: true },
        targetHandle: `void-drop://${result.record.sessionId}`,
        touchVerified: false,
        metadata: buildVoidDropAuditMetadata(result.record),
      });
      broadcastVoidDropsChanged();
    }
    return result ?? null;
  });

  ipcMain.handle('void-drop:remove', async (_, sessionId: string) => {
    const removed = voidDropRamStore.remove(sessionId);
    if (removed) {
      broadcastVoidDropsChanged();
    }
    return removed;
  });

  ipcMain.handle('void-drop:clear', async () => {
    const cleared = voidDropRamStore.clearAll();
    broadcastVoidDropsChanged();
    return cleared;
  });

  ipcMain.handle('void-drop:get-file-bytes', async (_, sessionId: string) => {
    return voidDropRamStore.getFileBytesBase64(sessionId);
  });

  ipcMain.handle('voidDrop:list-signing-identities', async (): Promise<{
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
  }> => {
    const registry = getSigningProviderRegistry();
    const ed25519Identities = await registry.ed25519Provider.listIdentities({ ensureLocal: true });
    const identities: Array<{
      id: string;
      label: string;
      algorithm: 'ed25519-ssh' | 'openpgp';
      fingerprint?: string;
      publicKeyOpenSsh?: string;
      hardwareBacked: boolean;
      source: string;
    }> = ed25519Identities.map((identity) => ({
      id: identity.id,
      label: identity.label,
      algorithm: 'ed25519-ssh' as const,
      ...(identity.metadata?.fingerprint ? { fingerprint: identity.metadata.fingerprint } : {}),
      ...(identity.metadata?.publicKeyOpenSsh ? { publicKeyOpenSsh: identity.metadata.publicKeyOpenSsh } : {}),
      hardwareBacked: Boolean(identity.isHardwareBacked),
      source: identity.metadata?.source || 'void-local',
    }));

    try {
      const gpgKeys = await openPgpCryptoProvider.listPublicKeys();
      for (const key of gpgKeys) {
        identities.push({
          id: key.keyId,
          label: key.uid || key.keyId,
          algorithm: 'openpgp',
          fingerprint: key.keyId,
          hardwareBacked: false,
          source: 'gpg',
        });
      }
    } catch {
      // GPG is optional; Ed25519 signing works without it.
    }

    return {
      identities,
      algorithms: registry.getAlgorithmStatuses(),
    };
  });

  ipcMain.handle(
    'voidDrop:sign',
    async (
      _,
      request: {
        payloadBase64: string;
        algorithm: 'ed25519-ssh' | 'openpgp' | 'ml-dsa';
        identityId?: string;
      }
    ): Promise<VoidDropSenderSignatureLayer> => {
      if (!request || typeof request.payloadBase64 !== 'string') {
        throw new Error('Invalid signing request: payloadBase64 is required.');
      }
      const registry = getSigningProviderRegistry();
      const algorithm = request.algorithm ?? 'ed25519-ssh';
      const payloadBuf = Buffer.from(request.payloadBase64, 'base64');
      try {
        let identity: IdentityRef | undefined;
        if (request.identityId) {
          if (algorithm === 'ed25519-ssh') {
            const available = await registry.ed25519Provider.listIdentities({ ensureLocal: true });
            identity = available.find(
              (item) =>
                item.id === request.identityId ||
                item.metadata?.fingerprint === request.identityId
            );
            if (!identity) {
              identity = {
                id: request.identityId,
                label: request.identityId,
                provider: 'ed25519-ssh',
              };
            }
          } else {
            identity = {
              id: request.identityId,
              label: request.identityId,
              provider: algorithm,
            };
          }
        }
        return await registry.signForEnvelope(algorithm, payloadBuf, identity, {
          userInitiated: true,
          caller: 'void-drop',
        });
      } finally {
        zeroizeBuffer(payloadBuf);
      }
    }
  );

  ipcMain.handle(
    'voidDrop:encrypt-recipient',
    async (_, request: VoidDropEncryptRecipientRequest): Promise<VoidDropEncryptRecipientResult> => {
      if (!request || typeof request.payloadBase64 !== 'string') {
        throw new Error('Invalid recipient encryption request: missing payloadBase64.');
      }
      if (typeof request.recipient !== 'string' || !request.recipient.trim()) {
        throw new Error('Recipient identifier is required.');
      }
      if (request.mode !== 'age' && request.mode !== 'age-pq' && request.mode !== 'openpgp') {
        throw new Error(`Unsupported recipient encryption mode: ${String(request.mode)}`);
      }

      const inputBuf = Buffer.from(request.payloadBase64, 'base64');
      let outputBytes: Uint8Array | undefined;
      try {
        if (request.mode === 'age' || request.mode === 'age-pq') {
          const parsedRecipient = parseAgeRecipient(request.recipient);
          if (!parsedRecipient) {
            throw new Error('Invalid age recipient. Expected an age1... or age1pq1... public key.');
          }
          if (request.mode === 'age-pq' && !parsedRecipient.isPostQuantum) {
            throw new Error('Post-quantum mode requires an age1pq1... or age1tagpq1... recipient.');
          }
          await refreshProcessPath();
          outputBytes = await sharedAgeCryptoProvider.encrypt(inputBuf, [parsedRecipient]);
          const isPostQuantum = Boolean(parsedRecipient.isPostQuantum);
          const outputView = Buffer.from(
            outputBytes.buffer,
            outputBytes.byteOffset,
            outputBytes.byteLength
          );
          return {
            mode: isPostQuantum ? 'age-pq' : 'age',
            ciphertextBase64: outputView.toString('base64'),
            isPostQuantum,
            extension: '.age',
          };
        }

        const trimmedRecipient = request.recipient.trim();
        if (trimmedRecipient.startsWith('-')) {
          throw new Error('Invalid OpenPGP recipient identifier.');
        }
        outputBytes = await openPgpCryptoProvider.encrypt(inputBuf, [
          {
            id: trimmedRecipient,
            kind: 'openpgp',
            algorithm: 'openpgp',
            isPostQuantum: false,
            isHardwareBacked: false,
          },
        ]);
        const outputView = Buffer.from(
          outputBytes.buffer,
          outputBytes.byteOffset,
          outputBytes.byteLength
        );
        return {
          mode: 'openpgp',
          ciphertextBase64: outputView.toString('base64'),
          armoredText: outputView.toString('utf8'),
          isPostQuantum: false,
          extension: '.gpg',
        };
      } finally {
        zeroizeBuffer(inputBuf);
        zeroizeBuffer(outputBytes);
      }
    }
  );

  ipcMain.handle(
    'voidDrop:sign-openpgp',
    async (_, request: VoidDropSignOpenPgpRequest) => {
      if (!request || typeof request.payloadBase64 !== 'string') {
        throw new Error('Invalid OpenPGP signing request: missing payloadBase64.');
      }
      const keyId =
        typeof request.keyId === 'string' && request.keyId.trim().length > 0
          ? request.keyId.trim()
          : undefined;
      if (keyId && keyId.startsWith('-')) {
        throw new Error('Invalid OpenPGP signing key identifier.');
      }
      const inputBuf = Buffer.from(request.payloadBase64, 'base64');
      try {
        const identity = {
          ...(keyId ? { id: keyId } : {}),
          label: 'OpenPGP signing key',
          provider: 'openpgp' as const,
          isPostQuantum: false,
        } as IdentityRef;
        return await openPgpSigningProvider.signDetached(inputBuf, identity, {
          caller: 'void-drop',
          purpose: 'Sign Void Drop payload',
          userInitiated: true,
        });
      } finally {
        zeroizeBuffer(inputBuf);
      }
    }
  );

  ipcMain.handle(
    'voidDrop:preflight-scan',
    async (_, input: DropPreflightScanInput) => {
      if (!input || typeof input !== 'object') {
        throw new Error('Invalid pre-flight scan request.');
      }
      return dropPreflightScanner.scanPayload({
        ...(typeof input.text === 'string' ? { text: input.text } : {}),
        ...(typeof input.bytesBase64 === 'string' ? { bytesBase64: input.bytesBase64 } : {}),
        ...(typeof input.mimeType === 'string' ? { mimeType: input.mimeType } : {}),
        ...(typeof input.fileName === 'string' ? { fileName: input.fileName } : {}),
      });
    }
  );

  ipcMain.handle(
    'voidDrop:preflight-apply-redaction',
    async (_, scanId: string) => {
      if (typeof scanId !== 'string' || !scanId.trim()) {
        throw new Error('Invalid pre-flight scanId.');
      }
      return dropPreflightScanner.applyRedaction(scanId.trim());
    }
  );

  ipcMain.handle('voidDrop:preflight-clear', async (_, scanId: string) => {
    if (typeof scanId !== 'string' || !scanId.trim()) {
      return false;
    }
    return dropPreflightScanner.clearScan(scanId.trim());
  });

  ipcMain.handle('pinentry:get-active', async () => {
    return activePinentryRequest;
  });

  ipcMain.handle('pinentry:resize', async (_, height: number) => {
    resizeGatekeeperWindow(height);
  });

  ipcMain.handle('pinentry:respond', async (_, response: PinentryResponse) => {
    resolveActiveGatekeeperPrompt({
      ok: response.ok,
      decision: response.ok ? 'approved' : 'cancelled',
      ...(response.pin !== undefined ? { pin: response.pin } : {}),
      ...(response.errorCode !== undefined ? { errorCode: response.errorCode } : {}),
      ...(response.errorMessage !== undefined ? { errorMessage: response.errorMessage } : {}),
    });
  });

  ipcMain.handle('pinentry:status', async () => {
    return getPinentryStatus(currentConfig);
  });

  ipcMain.handle('pinentry:test', async () => {
    return testPinentry();
  });

  ipcMain.handle('gatekeeper:get-active', async () => {
    return activeGatekeeperRequest;
  });

  ipcMain.handle('gatekeeper:resize', async (_, height: number) => {
    resizeGatekeeperWindow(height);
  });

  ipcMain.handle('gatekeeper:respond', async (_, response: GatekeeperPromptResponse) => {
    resolveActiveGatekeeperPrompt(response);
  });

  ipcMain.handle('gatekeeper:hide-hint', async () => {
    hardwareTouchController.dismissHint();
  });

  ipcMain.handle('gatekeeper:status', async () => {
    return getPinentryStatus(currentConfig);
  });

  ipcMain.handle('gatekeeper:test', async () => {
    return testPinentry();
  });

  ipcMain.handle(
    'gatekeeper:request-biometric',
    async (_, payload: BiometricPromptPayload): Promise<GatekeeperPromptResponse> => {
      const result = await biometricGatekeeperBridge.verify({
        reason: payload.reason,
        title: payload.title,
        vaultId: payload.vaultId,
        vaultAlias: payload.vaultAlias,
        mechanism: payload.mechanism,
        fallbackAvailable: payload.fallbackAvailable,
      });
      return {
        ok: result.ok,
        decision: result.decision,
        ...(result.errorMessage ? { errorMessage: result.errorMessage } : {}),
      };
    }
  );

  ipcMain.handle(
    'gatekeeper:request-agent-consent',
    async (
      _,
      payload: AgentConsentPromptPayload,
      caller?: CallerAttribution
    ): Promise<GatekeeperPromptResponse> => {
      return showGatekeeperPrompt({
        id: generateGatekeeperPromptId('agent'),
        mode: 'agent-consent',
        ...(caller ? { caller } : {}),
        payload,
      });
    }
  );

  const runCurrentSecurityPostureAudit = () =>
    runSecurityPostureAudit(currentConfig, {
      getAgeVaults: async () => {
        const mounted = vaultRegistry.listVaults().filter((v) => v.kind === 'void-native' || v.kind === 'age-git');
        const results = await Promise.all(
          mounted.map(async (v) => {
            try {
              const recipients = await vaultRegistry.get(v.id).getRecipients();
              return {
                id: v.id,
                alias: v.alias,
                kind: v.kind as 'void-native' | 'age-git',
                recipients,
                isDefault: v.isDefault,
              };
            } catch {
              return null;
            }
          })
        );
        return results.filter((x): x is NonNullable<typeof x> => x !== null);
      },
      getYubiKeyAgeSlots: async () => {
        const res = await listYubiKeyAgeSlots().catch(() => ({ slots: [] }));
        return res.slots;
      },
    });

  ipcMain.handle('security:posture-audit', async () => {
    const report = await runCurrentSecurityPostureAudit();
    if (report?.yubikey?.dec) {
      hardwareTouchController.setPolicy(report.yubikey.dec);
    }
    return report;
  });

  ipcMain.handle('security:harden-gpg-agent-ttl', async () => {
    await refreshProcessPath();
    return hardenGpgAgentTtl();
  });

  ipcMain.handle('security:enable-pinentry-void', async () => {
    await refreshProcessPath();
    currentConfig = {
      ...currentConfig,
      pinentry: {
        launch_when_closed: true,
        installed_version: '',
        binary_path: '',
        ...(currentConfig.pinentry || {}),
        enabled: true,
      },
    };
    saveConfig(currentConfig);
    let result = null;
    if (!process.env.VITEST && process.env.E2E_TEST !== 'true') {
      result = await reconcilePinentry(currentConfig, {
        appVersion: app.getVersion(),
        isPackaged: app.isPackaged,
        resourcesPath: process.resourcesPath,
        appPath: app.getAppPath(),
      });
      if (result.configChanged) {
        saveConfig(currentConfig);
      }
    }
    broadcastConfigChanged();
    const status = result?.status ?? (await getPinentryStatus(currentConfig));
    return {
      ok: !status.error && status.active,
      status,
      ...(status.error ? { error: status.error } : {}),
    };
  });

  ipcMain.handle(
    'security:set-yubikey-touch',
    async (_, req: SetYubiKeyTouchPolicyRequest) => {
      if (!req || typeof req !== 'object') {
        return { ok: false, slot: 'dec' as const, policy: 'on' as const, error: 'Invalid request payload.' };
      }
      await refreshProcessPath();
      const result = await setYubiKeyTouchPolicy({
        policy: req.policy,
        adminPin: req.adminPin,
        slot: req.slot,
      });
      if (result.ok && (!req.slot || req.slot === 'dec')) {
        hardwareTouchController.setPolicy(result.policy);
      }
      return result;
    }
  );

  ipcMain.handle('security:install-tool', async (_, toolId: string) => {
    if (!isInstallableToolId(toolId)) {
      return {
        ok: false,
        toolId,
        error: `Unknown or unsupported tool ID: ${String(toolId)}`,
      };
    }
    const result = await installTool(toolId);
    if (result.ok) {
      sharedAgeCryptoProvider.clearCache();
    }
    return result;
  });

  ipcMain.handle('security:tool-catalog', async () => {
    return getToolCatalog();
  });

  ipcMain.handle('win:show-quick-access', async () => {
    if (!quickAccessWindow || quickAccessWindow.isDestroyed()) return;
    quickAccessWindow.center();
    quickAccessWindow.show();
    quickAccessWindow.focus();
    quickAccessWindow.webContents.send('quick-access:show');
  });

  ipcMain.handle('win:hide-quick-access', async () => {
    quickAccessWindow?.hide();
  });

  ipcMain.handle('win:open-quick-create', async (_, draft?: QuickCreateDraft) => {
    showQuickCreate(draft);
  });

  ipcMain.handle('win:hide-quick-create', async () => {
    quickCreateWindow?.hide();
  });

  ipcMain.handle('win:resize-quick-create', async (_, height: number) => {
    if (!quickCreateWindow || quickCreateWindow.isDestroyed()) return;
    if (!Number.isFinite(height)) return;
    const clamped = Math.max(280, Math.min(620, Math.round(height)));
    const bounds = quickCreateWindow.getBounds();
    if (bounds.height !== clamped) {
      quickCreateWindow.setResizable(true);
      quickCreateWindow.setBounds({ ...bounds, height: clamped });
      quickCreateWindow.setResizable(false);
    }
  });

  ipcMain.handle('quick-create:get-draft', async () => {
    return pendingQuickCreateDraft;
  });

  ipcMain.handle('win:open-dashboard', async (_, action?: DashboardAction) => {
    showDashboard(action);
  });

  ipcMain.handle('win:minimize', async () => {
    dashboardWindow?.minimize();
  });

  ipcMain.handle('win:maximize', async () => {
    if (dashboardWindow) {
      if (dashboardWindow.isMaximized()) {
        dashboardWindow.unmaximize();
      } else {
        dashboardWindow.maximize();
      }
    }
  });

  ipcMain.handle('win:close', async (_, reallyQuit?: boolean) => {
    if (reallyQuit) {
      (app as any).isQuitting = true;
    }
    dashboardWindow?.close();
  });

  ipcMain.handle('gopass:pwgen', async (_, argsStr: string) => {
    return generatePasswordFromArgs(argsStr || '');
  });

  ipcMain.handle('win:hide-pwgen', async () => {
    pwgenWindow?.hide();
  });

  ipcMain.handle('gopass:mounts:list', async () => {
    return listMounts();
  });

  ipcMain.handle('gopass:mounts:add', async (_, alias: string, storePath: string) => {
    await addMount(alias, storePath);
  });

  ipcMain.handle('gopass:mounts:remove', async (_, alias: string) => {
    await removeMount(alias);
  });

  ipcMain.handle('gopass:binary:read', async (_, secretPath: string) => {
    let buffer: Buffer | null = null;
    try {
      buffer = await executeGopassBinary(['cat', secretPath]);
      if (buffer.length > MAX_BINARY_SECRET_SIZE_BYTES) {
        throw new Error(
          `Binary secret exceeds maximum allowed size (${MAX_BINARY_SECRET_SIZE_BYTES} bytes).`
        );
      }
      return buffer.toString('base64');
    } catch (err) {
      console.error('Binary read failed:', err);
      throw err;
    } finally {
      if (buffer) {
        buffer.fill(0);
      }
    }
  });

  ipcMain.handle('gopass:binary:import', async (_, secretPath: string, localPath: string) => {
    assertGopassStoreWritable(secretPath);
    await executeGopassBinary(['fscopy', localPath, secretPath]);
  });

  ipcMain.handle('gopass:binary:export', async (event, secretPath: string, filename: string) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return;
    const result = await dialog.showSaveDialog(window, {
      defaultPath: filename,
      title: 'Save Attachment',
    });
    if (result.canceled || !result.filePath) return;
    await executeGopassBinary(['fscopy', secretPath, result.filePath]);
  });

  ipcMain.handle('win:select-directory', async (event) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return null;
    const result = await dialog.showOpenDialog(window, {
      properties: ['openDirectory'],
    });
    if (result.canceled || !result.filePaths?.[0]) return null;
    approveVaultDirectory(result.filePaths[0]);
    return result.filePaths[0];
  });

  ipcMain.handle('shell:open-external', async (_, rawUrl: string): Promise<boolean> => {
    const safeUrl = parseSafeExternalUrl(rawUrl);
    if (!safeUrl) {
      return false;
    }
    await shell.openExternal(safeUrl);
    return true;
  });

  ipcMain.handle('totp:parse', async (_, input: string, defaults?: { issuer?: string; account?: string }) => {
    return parseTotpInput(input, defaults);
  });

  ipcMain.handle('totp:build-uri', async (_, config: TotpConfig) => {
    return buildTotpUri(config);
  });

  ipcMain.handle('totp:generate', async (_, uriOrConfig: TotpConfig | string) => {
    return generateTotpCode(uriOrConfig);
  });

  ipcMain.handle('totp:generate-qr', async (_, text: string) => {
    return QRCode.toDataURL(text, {
      errorCorrectionLevel: 'M',
      margin: 2,
      width: 260,
    });
  });

  ipcMain.handle('totp:decode-migration', async (_, uri: string) => {
    return decodeGoogleAuthMigrationUri(uri);
  });

  ipcMain.handle('totp:encode-migration', async (_, uris: string[]) => {
    return encodeGoogleAuthMigrationUris(uris);
  });

  ipcMain.handle('totp:decode-qr-image', async (_, imageBase64: string) => {
    if (typeof imageBase64 !== 'string' || !imageBase64.trim()) {
      return null;
    }
    const buf = Buffer.from(imageBase64, 'base64');
    return decodeQrFromImageBuffer(buf);
  });

  ipcMain.handle(
    'totp:decode-qr-rgba',
    async (_, payload: { data: Uint8Array; width: number; height: number }) => {
      if (!payload || !payload.data) {
        return null;
      }
      const bytes =
        payload.data instanceof Uint8Array ? payload.data : new Uint8Array(payload.data);
      return decodeQrFromRgba(bytes, payload.width, payload.height);
    }
  );

  ipcMain.handle('totp:copy-for-secret', async (event, secretPath: string, vaultId?: string) => {
    assertNonEmptyString(secretPath, 'secretPath');
    assertOptionalString(vaultId, 'vaultId');

    const ctx = buildRendererAccessContext(event);
    let auditVaultId = vaultId || 'gopass';
    const correlationId = randomUUID();
    let hardwareTouchVerified = false;
    let touchPolicy: YubiKeyTouchPolicy | undefined;
    let data: { password: string; metadata: Record<string, string>; rawBody: string; totpUri?: string };
    const registeredVaults = vaultRegistry.listVaults();
    if (registeredVaults.length > 0) {
      const targetVaultId = vaultId ?? vaultRegistry.getDefault()?.id;
      if (!targetVaultId) {
        throw new Error('No default vault is registered.');
      }
      auditVaultId = targetVaultId;
      const isGopassVault = getVaultKindSafe(targetVaultId) === 'gopass';
      const entry = isGopassVault
        ? await withGpgDecryptTracking(secretPath, () =>
            vaultRegistry.getEntry(targetVaultId, secretPath, ctx)
          ).then((t) => {
            hardwareTouchVerified = t.hardwareTouchVerified;
            touchPolicy = t.touchPolicy;
            return t.value;
          })
        : await vaultRegistry.getEntry(targetVaultId, secretPath, ctx);
      data = {
        password: entry.secret,
        metadata: entry.metadata,
        rawBody: entry.body,
        ...(entry.totpUri ? { totpUri: entry.totpUri } : {}),
      };
    } else {
      const tracked = await withGpgDecryptTracking(secretPath, () => showSecret(secretPath));
      data = tracked.value;
      hardwareTouchVerified = tracked.hardwareTouchVerified;
      touchPolicy = tracked.touchPolicy;
    }

    const uri = extractTotpFromSecret(data);
    if (!uri) {
      recordAuditEvent({
        eventType: 'clipboard_copy',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://${auditVaultId}/${secretPath}`,
        decision: 'approved',
        touchVerified: hardwareTouchVerified,
        metadata: {
          field: 'totp',
          copied: false,
          correlationId,
          ...(hardwareTouchVerified ? { touchSource: 'yubikey-openpgp', touchPolicy } : {}),
        },
      });
      return { copied: false, reason: 'No TOTP configured for this secret' };
    }

    const res = generateTotpCode(uri);
    await clipboardSecurity.write(res.code, {
      isSecret: true,
      purgeDelaySeconds: getClipboardPurgeDelaySeconds(),
    });
    recordAuditEvent({
      eventType: 'clipboard_copy',
      caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
      targetHandle: `void://${auditVaultId}/${secretPath}`,
      decision: 'approved',
      touchVerified: hardwareTouchVerified,
      metadata: {
        field: 'totp',
        copied: true,
        correlationId,
        ...(hardwareTouchVerified ? { touchSource: 'yubikey-openpgp', touchPolicy } : {}),
      },
    });
    return {
      copied: true,
      code: res.code,
      remainingSeconds: res.remainingSeconds,
      period: res.period,
    };
  });

  ipcMain.handle('totp:preview-for-secret', async (event, secretPath: string, vaultId?: string) => {
    assertNonEmptyString(secretPath, 'secretPath');
    assertOptionalString(vaultId, 'vaultId');

    const ctx = buildRendererAccessContext(event);
    let auditVaultId = vaultId || 'gopass';
    let hardwareTouchVerified = false;
    let touchPolicy: YubiKeyTouchPolicy | undefined;
    let data: { password: string; metadata: Record<string, string>; rawBody: string; totpUri?: string };
    const registeredVaults = vaultRegistry.listVaults();
    if (registeredVaults.length > 0) {
      const targetVaultId = vaultId ?? vaultRegistry.getDefault()?.id;
      if (!targetVaultId) {
        throw new Error('No default vault is registered.');
      }
      auditVaultId = targetVaultId;
      const isGopassVault = getVaultKindSafe(targetVaultId) === 'gopass';
      const entry = isGopassVault
        ? await withGpgDecryptTracking(secretPath, () =>
            vaultRegistry.getEntry(targetVaultId, secretPath, ctx)
          ).then((t) => {
            hardwareTouchVerified = t.hardwareTouchVerified;
            touchPolicy = t.touchPolicy;
            return t.value;
          })
        : await vaultRegistry.getEntry(targetVaultId, secretPath, ctx);
      data = {
        password: entry.secret,
        metadata: entry.metadata,
        rawBody: entry.body,
        ...(entry.totpUri ? { totpUri: entry.totpUri } : {}),
      };
    } else {
      const tracked = await withGpgDecryptTracking(secretPath, () => showSecret(secretPath));
      data = tracked.value;
      hardwareTouchVerified = tracked.hardwareTouchVerified;
      touchPolicy = tracked.touchPolicy;
    }

    const uri = extractTotpFromSecret(data);
    if (!uri) {
      recordAuditEvent({
        eventType: 'vault_read',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://${auditVaultId}/${secretPath}`,
        decision: 'approved',
        touchVerified: hardwareTouchVerified,
        metadata: {
          field: 'totp_preview',
          hasTotp: false,
          ...(hardwareTouchVerified ? { touchSource: 'yubikey-openpgp', touchPolicy } : {}),
        },
      });
      return { hasTotp: false, reason: 'No TOTP configured for this secret' };
    }

    const res = generateTotpCode(uri);
    recordAuditEvent({
      eventType: 'vault_read',
      caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
      targetHandle: `void://${auditVaultId}/${secretPath}`,
      decision: 'approved',
      touchVerified: false,
      metadata: { field: 'totp_preview', hasTotp: true },
    });
    return {
      hasTotp: true,
      code: res.code,
      formattedCode: res.formattedCode,
      nextCode: res.nextCode,
      nextFormattedCode: formatTotpCode(res.nextCode, res.config.encoder),
      remainingSeconds: res.remainingSeconds,
      period: res.period,
      encoder: res.config.encoder,
      issuer: res.config.issuer,
      account: res.config.account,
    };
  });

  ipcMain.handle('clipboard:write', async (event, text: string, isPassword?: boolean) => {
    const ctx = buildRendererAccessContext(event);
    await clipboardSecurity.write(text, {
      isSecret: !!isPassword,
      purgeDelaySeconds: getClipboardPurgeDelaySeconds(),
    });
    if (isPassword) {
      recordAuditEvent({
        eventType: 'clipboard_copy',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: 'clipboard:secret',
        decision: 'approved',
        touchVerified: false,
        metadata: { isPassword: true },
      });
    }
  });

  ipcMain.handle('vault:copy-field', async (event, secretPath: string, field: SecretField, vaultId?: string) => {
    if (field !== 'password' && field !== 'username' && field !== 'totp') {
      throw new Error(`Unsupported secret field: ${String(field)}`);
    }
    assertNonEmptyString(secretPath, 'secretPath');
    assertOptionalString(vaultId, 'vaultId');

    const ctx = buildRendererAccessContext(event);
    let auditVaultId = vaultId || 'gopass';
    const correlationId = randomUUID();
    let hardwareTouchVerified = false;
    let touchPolicy: YubiKeyTouchPolicy | undefined;
    try {
      let data: { password: string; metadata: Record<string, string>; rawBody: string; totpUri?: string };
      const registeredVaults = vaultRegistry.listVaults();
      if (registeredVaults.length > 0) {
        const targetVaultId = vaultId ?? vaultRegistry.getDefault()?.id;
        if (!targetVaultId) {
          throw new Error('No default vault is registered.');
        }
        auditVaultId = targetVaultId;
        const isGopassVault = getVaultKindSafe(targetVaultId) === 'gopass';
        const entry = isGopassVault
          ? await withGpgDecryptTracking(secretPath, () =>
              vaultRegistry.getEntry(targetVaultId, secretPath, ctx)
            ).then((t) => {
              hardwareTouchVerified = t.hardwareTouchVerified;
              touchPolicy = t.touchPolicy;
              return t.value;
            })
          : await vaultRegistry.getEntry(targetVaultId, secretPath, ctx);
        data = {
          password: entry.secret,
          metadata: entry.metadata,
          rawBody: entry.body,
          ...(entry.totpUri ? { totpUri: entry.totpUri } : {}),
        };
      } else {
        const tracked = await withGpgDecryptTracking(secretPath, () => showSecret(secretPath));
        data = tracked.value;
        hardwareTouchVerified = tracked.hardwareTouchVerified;
        touchPolicy = tracked.touchPolicy;
      }

      let value: string | undefined;
      if (field === 'totp') {
        const totpUri = extractTotpFromSecret(data);
        if (totpUri) {
          value = generateTotpCode(totpUri).code;
        }
      } else {
        value = extractSecretField(data, field);
      }
      if (!value) {
        recordAuditEvent({
          eventType: 'clipboard_copy',
          caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
          targetHandle: `void://${auditVaultId}/${secretPath}`,
          decision: 'approved',
          touchVerified: hardwareTouchVerified,
          metadata: {
            field,
            copied: false,
            correlationId,
            ...(hardwareTouchVerified ? { touchSource: 'yubikey-openpgp', touchPolicy } : {}),
          },
        });
        return { ok: true, copied: false };
      }
      await clipboardSecurity.write(value, {
        isSecret: field !== 'username',
        purgeDelaySeconds: getClipboardPurgeDelaySeconds(),
      });
      recordAuditEvent({
        eventType: 'clipboard_copy',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://${auditVaultId}/${secretPath}`,
        decision: 'approved',
        touchVerified: hardwareTouchVerified,
        metadata: {
          field,
          copied: true,
          correlationId,
          ...(hardwareTouchVerified ? { touchSource: 'yubikey-openpgp', touchPolicy } : {}),
        },
      });
      return { ok: true, copied: true };
    } catch (err) {
      recordAuditEvent({
        eventType: err instanceof PolicyViolationError ? 'policy_deny' : 'clipboard_copy',
        caller: { id: ctx.caller || 'void-ui', verified: Boolean(ctx.userInitiated) },
        targetHandle: `void://${auditVaultId}/${secretPath}`,
        decision: err instanceof PolicyViolationError ? 'denied' : 'error',
        touchVerified: false,
        metadata: { field, copied: false },
      });
      throw err;
    }
  });

  const activeRendererGetAbortBySender = new Map<number, AbortController>();

  const beginSenderDecryptAbort = (event?: Electron.IpcMainInvokeEvent): { senderId?: number; controller: AbortController } => {
    const senderId = event?.sender?.id;
    const controller = new AbortController();
    if (senderId !== undefined) {
      const previous = activeRendererGetAbortBySender.get(senderId);
      if (previous) {
        previous.abort();
      }
      activeRendererGetAbortBySender.set(senderId, controller);
    }
    return { senderId, controller };
  };

  const endSenderDecryptAbort = (senderId: number | undefined, controller: AbortController): void => {
    if (senderId !== undefined && activeRendererGetAbortBySender.get(senderId) === controller) {
      activeRendererGetAbortBySender.delete(senderId);
    }
  };

  ipcMain.handle('vault:binary:read', async (event, vaultId: string, id: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(id, 'entry id');
    const ctx = buildRendererAccessContext(event);
    const { senderId, controller } = beginSenderDecryptAbort(event);
    let buffer: Buffer | null = null;
    try {
      const stream = await vaultRegistry.readBinaryStream(vaultId, id, {
        ...ctx,
        signal: controller.signal,
      });
      buffer = await readStreamIntoLimitedBuffer(stream, MAX_BINARY_SECRET_SIZE_BYTES);
      return buffer.toString('base64');
    } finally {
      endSenderDecryptAbort(senderId, controller);
      if (buffer) {
        buffer.fill(0);
      }
    }
  });

  ipcMain.handle('vault:binary:write', async (event, vaultId: string, id: string, fileToken: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(id, 'entry id');
    assertNonEmptyString(fileToken, 'fileToken');
    const ctx = buildRendererAccessContext(event);
    let fileBuffer: Buffer | null = null;
    let uploadCopy: Buffer | null = null;
    try {
      fileBuffer = fileTokenStore.readBuffer(fileToken, MAX_BINARY_SECRET_SIZE_BYTES);
      uploadCopy = Buffer.from(fileBuffer);
      await vaultRegistry.writeBinaryStream(vaultId, id, Readable.from([uploadCopy]), ctx);
    } finally {
      if (fileBuffer) {
        fileBuffer.fill(0);
      }
      if (uploadCopy) {
        uploadCopy.fill(0);
      }
    }
  });

  ipcMain.handle('vault:binary:export', async (event, vaultId: string, id: string, filename: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(id, 'entry id');
    assertNonEmptyString(filename, 'filename');
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return;
    const result = await dialog.showSaveDialog(window, {
      defaultPath: filename,
      title: 'Save Attachment',
    });
    if (result.canceled || !result.filePath) return;
    const ctx = buildRendererAccessContext(event);
    let buffer: Buffer | null = null;
    try {
      const stream = await vaultRegistry.readBinaryStream(vaultId, id, ctx);
      buffer = await readStreamIntoLimitedBuffer(stream, MAX_BINARY_SECRET_SIZE_BYTES);
      await fsPromises.writeFile(result.filePath, buffer, { mode: 0o600 });
    } finally {
      if (buffer) {
        buffer.fill(0);
      }
    }
  });

  ipcMain.handle('vault:set-identity-file', async (_, vaultId: string, fileToken: string): Promise<VaultDescriptor> => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(fileToken, 'fileToken');
    const desc = findVaultDescriptor(vaultId);
    if (!desc) {
      throw new Error(`Vault not found: ${vaultId}`);
    }
    if (desc.kind === 'gopass') {
      throw new Error('Identity files only apply to void-native and age-git vaults.');
    }
    let resolvedFilePath: string;
    try {
      resolvedFilePath = fileTokenStore.resolvePath(fileToken);
    } finally {
      fileTokenStore.release(fileToken);
    }
    if (AGE_SECRET_KEY_LINE_RE.test(resolvedFilePath.trim()) || CONTROL_CHAR_LINE_RE.test(resolvedFilePath)) {
      throw new Error('Invalid identity file path.');
    }
    const existingVc = getEffectiveVaultConfigs(currentConfig).find((vc) => vc.id === vaultId);
    const mergedIdentityPaths = sanitizeIdentityListDefensive([
      ...(existingVc?.identityPaths ?? []),
      resolvedFilePath,
    ]);
    updateVaultConfigAndRegistryMeta(
      vaultId,
      { identityPaths: mergedIdentityPaths },
      { reregisterBackend: true }
    );
    return findVaultDescriptor(vaultId)!;
  });

  ipcMain.handle('vault:list-vaults', async () => {
    const configs = getEffectiveVaultConfigs(currentConfig);
    return Promise.all(
      vaultRegistry.listVaults().map(async (v) => {
        let next = v;
        if (vaultRegistry.has(v.id)) {
          const backend = vaultRegistry.get(v.id);
          if (backend instanceof VoidNativeBackend && !backend.hasCachedIndex()) {
            next = { ...next, indexLocked: true };
          }
        }
        if (!next.remoteUrl) {
          const vc = configs.find((c) => c.id === next.id);
          const detected = await detectRemoteForVaultDescriptor(next, vc);
          if (detected) {
            next = { ...next, remoteUrl: detected };
          }
        }
        return next;
      })
    );
  });

  ipcMain.handle('vault:list', async (event, vaultId?: string) => {
    assertOptionalString(vaultId, 'vaultId');
    const callerWin = event?.sender ? BrowserWindow.fromWebContents(event.sender) : null;
    const isHiddenWindow =
      process.env.VITEST !== 'true' &&
      process.env.E2E_TEST !== 'true' &&
      callerWin !== null &&
      typeof callerWin.isVisible === 'function' &&
      !callerWin.isVisible();
    if (isHiddenWindow) {
      if (vaultId !== undefined) {
        if (vaultRegistry.has(vaultId)) {
          const backend = vaultRegistry.get(vaultId);
          if (backend instanceof VoidNativeBackend && !backend.hasCachedIndex()) {
            return [];
          }
        }
      } else {
        const mounted = vaultRegistry.listVaults();
        const lists = await Promise.all(
          mounted.map(async (v) => {
            const backend = vaultRegistry.get(v.id);
            if (backend instanceof VoidNativeBackend && !backend.hasCachedIndex()) {
              return [];
            }
            return vaultRegistry.listEntries(v.id);
          })
        );
        return lists.flat();
      }
    }
    return vaultRegistry.listEntries(vaultId);
  });

  ipcMain.handle('vault:cancel-pending-get', async (event): Promise<boolean> => {
    const senderId = event?.sender?.id;
    if (senderId === undefined) return false;
    const existing = activeRendererGetAbortBySender.get(senderId);
    if (!existing) return false;
    activeRendererGetAbortBySender.delete(senderId);
    existing.abort();
    return true;
  });

  ipcMain.handle('vault:get', async (event, vaultId: string, id: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(id, 'entry id');
    const ctx = buildRendererAccessContext(event);
    const { senderId, controller } = beginSenderDecryptAbort(event);
    const getCtx = { ...ctx, signal: controller.signal };
    try {
      if (getVaultKindSafe(vaultId) === 'gopass') {
        const tracked = await withGpgDecryptTracking(id, () =>
          vaultRegistry.getEntry(vaultId, id, getCtx)
        );
        return tracked.value;
      }
      return await vaultRegistry.getEntry(vaultId, id, getCtx);
    } finally {
      endSenderDecryptAbort(senderId, controller);
    }
  });

  ipcMain.handle('vault:put', async (event, vaultId: string, entry: VaultEntry) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertValidVaultEntry(entry);
    const ctx = buildRendererAccessContext(event);
    await vaultRegistry.putEntry(vaultId, entry, ctx);
    if (dashboardWindow && !dashboardWindow.isDestroyed()) {
      dashboardWindow.webContents.send('gopass:secrets-changed', entry.path || entry.id);
    }
    if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
      quickAccessWindow.webContents.send('gopass:secrets-changed', entry.path || entry.id);
    }
    const vc = getEffectiveVaultConfigs(currentConfig).find((v) => v.id === vaultId);
    if (vc?.autoSyncOnWrite || currentConfig.gopass_core.auto_sync_on_write) {
      vaultRegistry.sync(vaultId).catch((err) => console.error('Vault auto-sync failed:', err));
    }
  });

  ipcMain.handle('vault:delete', async (event, vaultId: string, id: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    assertNonEmptyString(id, 'entry id');
    const ctx = buildRendererAccessContext(event);
    await vaultRegistry.deleteEntry(vaultId, id, ctx);
    if (dashboardWindow && !dashboardWindow.isDestroyed()) {
      dashboardWindow.webContents.send('gopass:secrets-changed', id);
    }
    if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
      quickAccessWindow.webContents.send('gopass:secrets-changed', id);
    }
    const vc = getEffectiveVaultConfigs(currentConfig).find((v) => v.id === vaultId);
    if (vc?.autoSyncOnWrite || currentConfig.gopass_core.auto_sync_on_write) {
      vaultRegistry.sync(vaultId).catch((err) => console.error('Vault auto-sync failed:', err));
    }
  });

  ipcMain.handle(
    'vault:move',
    async (event, vaultId: string, fromId: string, toPath: string, force = false) => {
      assertNonEmptyString(vaultId, 'vaultId');
      assertNonEmptyString(fromId, 'entry id');
      assertNonEmptyString(toPath, 'destination path');
      const ctx = buildRendererAccessContext(event);
      await vaultRegistry.moveEntry(vaultId, fromId, toPath, ctx, { force: Boolean(force) });
      if (dashboardWindow && !dashboardWindow.isDestroyed()) {
        dashboardWindow.webContents.send('gopass:secrets-changed', toPath);
      }
      if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
        quickAccessWindow.webContents.send('gopass:secrets-changed', toPath);
      }
      if (currentConfig.gopass_core.auto_sync_on_write) {
        vaultRegistry.sync(vaultId).catch(err => console.error('Vault sync failed:', err));
      }
    }
  );

  ipcMain.handle(
    'vault:move-batch',
    async (event, vaultId: string, moves: MoveOperation[], force = false) => {
      assertNonEmptyString(vaultId, 'vaultId');
      if (!Array.isArray(moves)) {
        throw new Error('moves must be an array.');
      }
      for (const op of moves) {
        assertNonEmptyString(op?.from, 'move source');
        assertNonEmptyString(op?.to, 'move destination');
      }
      const ctx = buildRendererAccessContext(event);
      const result = await vaultRegistry.moveEntries(vaultId, moves, ctx, { force: Boolean(force) });
      if (result.moved.length > 0) {
        const lastTarget = result.moved[result.moved.length - 1].to;
        if (dashboardWindow && !dashboardWindow.isDestroyed()) {
          dashboardWindow.webContents.send('gopass:secrets-changed', lastTarget);
        }
        if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
          quickAccessWindow.webContents.send('gopass:secrets-changed', lastTarget);
        }
        if (currentConfig.gopass_core.auto_sync_on_write) {
          vaultRegistry.sync(vaultId).catch(err => console.error('Vault sync failed:', err));
        }
      }
      return result;
    }
  );

  ipcMain.handle('vault:sync', async (_, vaultId?: string) => {
    assertOptionalString(vaultId, 'vaultId');
    await vaultRegistry.sync(vaultId);
  });

  ipcMain.handle('vault:recipients', async (_, vaultId: string) => {
    assertNonEmptyString(vaultId, 'vaultId');
    return vaultRegistry.getRecipients(vaultId);
  });

  ipcMain.handle('vault:pwgen', async (_, argsStr?: string) => {
    assertOptionalString(argsStr, 'argsStr');
    return generatePasswordFromArgs(argsStr || '');
  });

  ipcMain.handle('vault:vcs-capabilities', async () => {
    return getVcsCapabilities();
  });

  ipcMain.handle('vault:get-default-path', async (_, alias?: string): Promise<{ path: string }> => {
    const resolved = await resolveDefaultVaultDirectory(alias);
    return { path: resolved };
  });

  ipcMain.handle(
    'vault:ssh-ensure-key',
    async (
      _,
      req: { keyId: string; label?: string; forceRegenerate?: boolean }
    ): Promise<SshKeyInfo> => {
      assertNonEmptyString(req?.keyId, 'keyId');
      return ensureVaultSshKey({
        userDataDir: app.getPath('userData'),
        keyId: req.keyId,
        label: req.label,
        forceRegenerate: Boolean(req.forceRegenerate),
      });
    }
  );

  ipcMain.handle('vault:ssh-gh-status', async (): Promise<GhCliStatus> => {
    return checkGhCliStatus();
  });

  ipcMain.handle(
    'vault:ssh-add-github-deploy-key',
    async (
      _,
      req: { remoteUrl: string; publicKeyPath: string; title?: string }
    ): Promise<AddGitHubDeployKeyResult> => {
      assertNonEmptyString(req?.remoteUrl, 'remoteUrl');
      assertNonEmptyString(req?.publicKeyPath, 'publicKeyPath');
      return addGitHubDeployKeyViaGh({
        remoteUrl: req.remoteUrl,
        publicKeyPath: req.publicKeyPath,
        title: req.title,
      });
    }
  );

  ipcMain.handle('vault:test-remote', async (_, options: TestRemoteOptions): Promise<TestRemoteResult> => {
    try {
      const cleanUrl = validateRemoteUrl(options?.url || '');
      const sshKeyPath = options?.sshAuthMode === 'void-managed' ? options?.sshKeyPath : undefined;
      const adapter = new GitSyncAdapter(undefined, sshKeyPath ? { sshKeyPath } : undefined);
      return await adapter.testRemote(cleanUrl);
    } catch (err: any) {
      return {
        ok: false,
        reachable: false,
        message: err?.message || 'Invalid remote URL.',
      };
    }
  });

  ipcMain.handle('vault:get-remote', async (_, vaultId: string): Promise<VaultRemoteInfo> => {
    assertNonEmptyString(vaultId, 'vaultId');
    const desc = findVaultDescriptor(vaultId);
    if (!desc) {
      throw new Error(`Vault not found: ${vaultId}`);
    }
    const vc = getEffectiveVaultConfigs(currentConfig).find((v) => v.id === vaultId);
    const sshAuthMode: SshAuthMode = vc?.sshAuthMode || 'void-managed';
    let remoteUrl: string | null = vc?.remoteUrl || null;
    let readmeMeta: {
      readmeExists?: boolean;
      readmeIsVoidManaged?: boolean;
      isNested?: boolean;
      relativeSubdir?: string;
    } = {};
    try {
      const repoPath = await resolveVaultRepoPath(desc);
      const adapter =
        desc.kind === 'gopass'
          ? new GitSyncAdapter()
          : await createVcsSyncAdapter({
              repoPath,
              preferredVcs: desc.vcs,
              sshKeyPath: getVaultSshKeyPath(vc),
            });
      const detected = await adapter.getRemote?.(repoPath);
      if (detected !== undefined) {
        remoteUrl = detected;
        detectedRemoteCache.set(vaultId, detected);
      }
      const readmeStatus = await inspectVaultReadme(repoPath, {
        alias: desc.alias,
        kind: desc.kind,
        vcs: desc.vcs,
        remoteUrl,
      }).catch(() => null);
      if (readmeStatus) {
        readmeMeta = {
          readmeExists: readmeStatus.exists,
          readmeIsVoidManaged: readmeStatus.isVoidManaged,
          isNested: readmeStatus.isNested,
          ...(readmeStatus.relativeSubdir ? { relativeSubdir: readmeStatus.relativeSubdir } : {}),
        };
      }
    } catch {
      // Fall back to config value when repo path cannot be probed
    }
    return {
      remoteUrl,
      remoteName: 'origin',
      sshAuthMode,
      ...(vc?.sshKeyPath ? { sshKeyPath: vc.sshKeyPath } : {}),
      ...(desc.vcs ? { vcs: desc.vcs } : {}),
      githubRepo: remoteUrl ? parseGitHubRemote(remoteUrl) : null,
      ...readmeMeta,
    };
  });

  ipcMain.handle('vault:readme-status', async (_, vaultId: string): Promise<VaultReadmeStatus> => {
    assertNonEmptyString(vaultId, 'vaultId');
    const desc = findVaultDescriptor(vaultId);
    if (!desc) {
      throw new Error(`Vault not found: ${vaultId}`);
    }
    const repoPath = await resolveVaultRepoPath(desc);
    return inspectVaultReadme(repoPath, {
      alias: desc.alias,
      kind: desc.kind,
      vcs: desc.vcs,
      remoteUrl: desc.remoteUrl,
    });
  });

  ipcMain.handle(
    'vault:readme-preview',
    async (_, options: PreviewVaultReadmeOptions): Promise<VaultReadmeStatus> => {
      const alias = (options?.alias || '').trim() || 'vault';
      const kind: VaultKind =
        options?.kind === 'age-git' || options?.kind === 'gopass' ? options.kind : 'void-native';
      const vcs = options?.vcs;
      const remoteUrl = options?.remoteUrl || null;
      const rawPath = (options?.path || '').trim();

      if (rawPath) {
        const resolved = path.resolve(rawPath);
        const normalized = normalizeDirectoryPath(resolved);
        const configuredPaths = [
          ...(currentConfig?.vaults ?? []).map((v) => v.path),
          ...vaultRegistry.listVaults().map((v) => v.path || ''),
        ].filter(Boolean);
        const isApproved =
          !isSystemRootOrForbiddenPath(resolved) &&
          (approvedVaultDirectories.has(normalized) ||
            configuredPaths.some((p) => normalizeDirectoryPath(p) === normalized));
        if (isApproved) {
          return inspectVaultReadme(resolved, { alias, kind, vcs, remoteUrl }).catch(() => ({
            exists: false,
            isVoidManaged: false,
            isNested: false,
            previewMarkdown: generateVaultReadme({ alias, kind, vcs, remoteUrl }),
          }));
        }
      }

      return {
        exists: false,
        isVoidManaged: false,
        isNested: false,
        previewMarkdown: generateVaultReadme({ alias, kind, vcs, remoteUrl }),
      };
    }
  );

  ipcMain.handle(
    'vault:write-readme',
    async (_, options: WriteVaultReadmeOptions): Promise<WriteVaultReadmeResult> => {
      assertNonEmptyString(options?.vaultId, 'vaultId');
      const desc = findVaultDescriptor(options.vaultId);
      if (!desc) {
        throw new Error(`Vault not found: ${options.vaultId}`);
      }
      if (desc.readOnly) {
        throw new PolicyViolationError(`Vault '${desc.alias}' is mounted read-only.`);
      }
      const vc = getEffectiveVaultConfigs(currentConfig).find((v) => v.id === desc.id);
      const repoPath = await resolveVaultRepoPath(desc);
      const adapter =
        desc.kind === 'gopass'
          ? new GitSyncAdapter(undefined, getVaultSshKeyPath(vc) ? { sshKeyPath: getVaultSshKeyPath(vc) } : undefined)
          : await createVcsSyncAdapter({
              repoPath,
              preferredVcs: desc.vcs,
              sshKeyPath: getVaultSshKeyPath(vc),
            });

      const result = await writeVaultReadme({
        repoPath,
        alias: desc.alias,
        kind: desc.kind,
        vcs: desc.vcs,
        remoteUrl: desc.remoteUrl,
        overwrite: Boolean(options.overwrite),
        commit: options.commit !== false,
        vcsAdapter: adapter,
      });

      if (options.syncAfter && result.written) {
        try {
          await vaultRegistry.sync(desc.id);
        } catch (err: any) {
          return {
            ...result,
            syncError: err?.message || 'Sync failed after writing README.md.',
          };
        }
      }

      return result;
    }
  );

  ipcMain.handle('vault:set-remote', async (_, options: SetVaultRemoteOptions): Promise<SetVaultRemoteResult> => {
    assertNonEmptyString(options?.vaultId, 'vaultId');
    const desc = findVaultDescriptor(options.vaultId);
    if (!desc) {
      throw new Error(`Vault not found: ${options.vaultId}`);
    }
    const repoPath = await resolveVaultRepoPath(desc);
    const rawUrl = (options.remoteUrl || '').trim();
    detectedRemoteCache.delete(options.vaultId);
    const sshAuthMode: SshAuthMode = options.sshAuthMode || 'void-managed';
    const sshKeyPath = sshAuthMode === 'void-managed' ? options.sshKeyPath?.trim() || undefined : undefined;

    const adapter =
      desc.kind === 'gopass'
        ? new GitSyncAdapter(undefined, sshKeyPath ? { sshKeyPath } : undefined)
        : await createVcsSyncAdapter({
            repoPath,
            preferredVcs: desc.vcs,
            sshKeyPath,
          });

    let cleanUrl: string | null = null;
    if (!rawUrl) {
      await adapter.removeRemote?.(repoPath);
      updateVaultConfigAndRegistryMeta(
        options.vaultId,
        {
          remoteUrl: undefined,
          sshAuthMode,
          sshKeyPath,
        },
        { reregisterBackend: true }
      );
    } else {
      cleanUrl = validateRemoteUrl(rawUrl);
      await adapter.setRemote?.(repoPath, cleanUrl);
      updateVaultConfigAndRegistryMeta(
        options.vaultId,
        {
          remoteUrl: cleanUrl,
          sshAuthMode,
          sshKeyPath,
        },
        { reregisterBackend: true }
      );
    }

    let readmeWritten: boolean | undefined;
    let readmeSkippedExisting: boolean | undefined;
    if (cleanUrl && options.writeReadme) {
      if (desc.readOnly) {
        throw new PolicyViolationError(`Vault '${desc.alias}' is mounted read-only.`);
      }
      const readmeRes = await writeVaultReadme({
        repoPath,
        alias: desc.alias,
        kind: desc.kind,
        vcs: desc.vcs,
        remoteUrl: cleanUrl,
        overwrite: Boolean(options.overwriteReadme),
        commit: true,
        vcsAdapter: adapter,
      });
      readmeWritten = readmeRes.written;
      readmeSkippedExisting = readmeRes.skippedExisting;
    }

    let pushed = false;
    let syncError: string | undefined;
    if (cleanUrl && options.pushNow) {
      try {
        await vaultRegistry.sync(options.vaultId);
        pushed = true;
      } catch (err: any) {
        syncError = err?.message || 'Initial sync failed.';
      }
    }

    const updatedVault = findVaultDescriptor(options.vaultId)!;
    const readmeMeta = await inspectVaultReadme(repoPath, {
      alias: updatedVault.alias,
      kind: updatedVault.kind,
      vcs: updatedVault.vcs,
      remoteUrl: cleanUrl,
    }).catch(() => null);

    return {
      vault: updatedVault,
      remote: {
        remoteUrl: cleanUrl,
        remoteName: 'origin',
        sshAuthMode,
        ...(sshKeyPath ? { sshKeyPath } : {}),
        ...(updatedVault.vcs ? { vcs: updatedVault.vcs } : {}),
        githubRepo: cleanUrl ? parseGitHubRemote(cleanUrl) : null,
        ...(readmeMeta
          ? {
              readmeExists: readmeMeta.exists,
              readmeIsVoidManaged: readmeMeta.isVoidManaged,
              isNested: readmeMeta.isNested,
              ...(readmeMeta.relativeSubdir ? { relativeSubdir: readmeMeta.relativeSubdir } : {}),
            }
          : {}),
      },
      ...(options.pushNow ? { pushed } : {}),
      ...(syncError ? { syncError } : {}),
      ...(readmeWritten !== undefined ? { readmeWritten } : {}),
      ...(readmeSkippedExisting !== undefined ? { readmeSkippedExisting } : {}),
    };
  });

  ipcMain.handle('vault:clone', async (_, options: CloneVaultOptions): Promise<CloneVaultResult> => {
    const cleanUrl = validateRemoteUrl(options?.remoteUrl || '');
    const alias = (options?.alias || deriveAliasFromRemoteUrl(cleanUrl)).trim();
    const rawTargetPath = (options?.targetPath || '').trim();
    if (!alias) {
      throw new Error('Vault alias is required.');
    }
    if (!rawTargetPath) {
      throw new Error('Destination directory path is required.');
    }

    const targetPath = assertApprovedVaultDirectory(rawTargetPath);
    const vaultId = slugifyVaultId(alias);
    if (vaultRegistry.has(vaultId)) {
      throw new Error(`A vault with ID '${vaultId}' is already mounted.`);
    }

    if (await pathExists(targetPath)) {
      const existing = await fsPromises.readdir(targetPath);
      if (existing.length > 0) {
        throw new Error(`Destination directory already contains ${existing.length} item(s). Choose an empty or new directory.`);
      }
    }

    const sshAuthMode: SshAuthMode = options.sshAuthMode || 'void-managed';
    const sshKeyPath = sshAuthMode === 'void-managed' ? options.sshKeyPath?.trim() || undefined : undefined;
    const stagingPath = `${targetPath}.void-cloning-${randomBytes(6).toString('hex')}`;

    try {
      const jjAvailable = options.vcs === 'git' ? false : await isJjInstalled();
      const useJj = options.vcs === 'jj' ? true : options.vcs === 'git' ? false : jjAvailable;
      let resolvedVcs: VcsKind = useJj ? 'jj' : 'git';
      const cloneAdapter = useJj
        ? new JjSyncAdapter(undefined, sshKeyPath ? { sshKeyPath } : undefined)
        : new GitSyncAdapter(undefined, sshKeyPath ? { sshKeyPath } : undefined);

      await cloneAdapter.clone(cleanUrl, stagingPath);

      const detected = await detectVaultKindFromDirectory(stagingPath);
      if (detected.empty) {
        throw new Error(
          'Remote repository is empty. Create a new vault and attach this remote URL instead.'
        );
      }

      if (detected.kind === 'gopass') {
        resolvedVcs = 'git';
        // Remove jj metadata so gopass sees a standard Git repository (colocated clone created .git).
        await fsPromises.rm(path.join(stagingPath, '.jj'), { recursive: true, force: true }).catch(() => {});
      }

      if (await pathExists(targetPath)) {
        await fsPromises.rmdir(targetPath);
      }
      await fsPromises.rename(stagingPath, targetPath);

      if (detected.kind === 'gopass') {
        try {
          await addMount(alias, targetPath);
        } catch (err) {
          console.warn(`Best-effort gopass addMount failed for cloned vault '${alias}':`, err);
        }
      }

      const existingConfigs = getEffectiveVaultConfigs(currentConfig);
      const shouldBeDefault = existingConfigs.length === 0;
      const newConfig: VaultConfig = {
        id: vaultId,
        alias,
        kind: detected.kind,
        path: targetPath,
        isDefault: shouldBeDefault,
        vcs: resolvedVcs,
        remoteUrl: cleanUrl,
        sshAuthMode,
        ...(sshKeyPath ? { sshKeyPath } : {}),
        ...(options.readOnly ? { readOnly: true } : {}),
        ...(detected.kind === 'gopass' ? { legacyStoreAlias: alias } : {}),
      };

      const backend = createVaultBackendFromConfig(newConfig);
      vaultRegistry.register(backend, {
        alias,
        isDefault: shouldBeDefault,
        readOnly: options.readOnly,
        vcs: resolvedVcs,
        path: targetPath,
        remoteUrl: cleanUrl,
        sshAuthMode,
      });
      persistVaultConfigs([...existingConfigs, newConfig]);

      return {
        vault: findVaultDescriptor(vaultId)!,
        detectedKind: detected.kind,
        needsIdentityAttachment: detected.kind !== 'gopass',
        remoteUrl: cleanUrl,
      };
    } catch (err) {
      await fsPromises.rm(stagingPath, { recursive: true, force: true }).catch(() => {});
      throw err;
    }
  });

  ipcMain.handle('vault:create', async (_, options: CreateVaultOptions): Promise<VaultDescriptor> => {
    const alias = (options?.alias || '').trim();
    const rawTargetPath = (options?.path || '').trim();
    const kind = options?.kind;
    if (!alias) {
      throw new Error('Vault alias is required.');
    }
    if (!rawTargetPath) {
      throw new Error('Vault directory path is required.');
    }
    if (kind !== 'void-native' && kind !== 'age-git' && kind !== 'gopass') {
      throw new Error(`Unsupported vault kind: ${String(kind)}`);
    }

    const targetPath = assertApprovedVaultDirectory(rawTargetPath);
    const vaultId = slugifyVaultId(alias);
    if (vaultRegistry.has(vaultId)) {
      throw new Error(`A vault with ID '${vaultId}' is already mounted.`);
    }

    let resolvedVcs: VcsKind | undefined = options.vcs;
    let backend;
    const cleanRemoteUrl = options.remoteUrl?.trim() ? validateRemoteUrl(options.remoteUrl) : undefined;
    const sshAuthMode: SshAuthMode | undefined = cleanRemoteUrl
      ? options.sshAuthMode || 'void-managed'
      : undefined;
    const sshKeyPath =
      cleanRemoteUrl && sshAuthMode === 'void-managed' ? options.sshKeyPath?.trim() || undefined : undefined;
    const vcsOpts = sshKeyPath ? { sshKeyPath } : undefined;

    if (kind === 'gopass') {
      await addMount(alias, targetPath);
      if (cleanRemoteUrl) {
        const gitAdapter = new GitSyncAdapter(undefined, vcsOpts);
        await gitAdapter.setRemote(targetPath, cleanRemoteUrl);
      }
      backend = new GopassBackend({
        id: vaultId,
        storePath: targetPath,
        storePrefix: alias !== 'root' ? alias : undefined,
      });
    } else {
      const recipients = parseRecipientStrings(options.recipients || []);
      if (kind === 'void-native' && recipients.length === 0) {
        throw new Error(
          'At least one valid age recipient is required when creating a Void Native vault.'
        );
      }

      const ageInfo = await (async () => {
        await refreshProcessPath();
        return sharedAgeCryptoProvider.detectBinary(true);
      })();
      if (!ageInfo.available) {
        throw new Error(
          'The `age` CLI binary is required to create an age-encrypted vault. Install age (v1.3+ recommended for PQ support) and try again.'
        );
      }

      await fsPromises.mkdir(targetPath, { recursive: true });
      const vcsAdapter = await createVcsSyncAdapter({ preferredVcs: options.vcs, sshKeyPath });
      resolvedVcs = vcsAdapter.kind;

      if (kind === 'age-git') {
        const recipientsPath = path.join(targetPath, AGE_RECIPIENTS_FILENAME);
        const ageProvider = createVaultAgeProvider(undefined, { recipientsFilePath: recipientsPath });
        if (recipients.length > 0) {
          await ageProvider.writeRecipients(recipientsPath, recipients);
        }
        const ageBackend = new AgeGitBackend({
          id: vaultId,
          repoPath: targetPath,
          cryptoProvider: ageProvider,
          vcsAdapter,
          fallbackVcsAdapter: new GitSyncAdapter(undefined, vcsOpts),
          preferredVcs: resolvedVcs,
        });
        await ageBackend.init({ preferredVcs: resolvedVcs });
        backend = ageBackend;
      } else {
        await writeVoidNativeHeader(targetPath, recipients);
        const nativeBackend = new VoidNativeBackend({
          id: vaultId,
          repoPath: targetPath,
          cryptoProvider: createVaultAgeProvider(),
          vcsAdapter,
          fallbackVcsAdapter: new GitSyncAdapter(undefined, vcsOpts),
          preferredVcs: resolvedVcs,
          cryptoSuite: DEFAULT_CRYPTO_SUITE,
          loadTrustedPolicies: () => loadTrustedPoliciesForVault(vaultId),
          saveTrustedPolicies: (policies) => saveTrustedPoliciesForVault(vaultId, policies),
        });
        await nativeBackend.init({ preferredVcs: resolvedVcs });
        backend = nativeBackend;
      }

      if (cleanRemoteUrl) {
        await vcsAdapter.setRemote?.(targetPath, cleanRemoteUrl);
      }
    }

    const existingConfigs = getEffectiveVaultConfigs(currentConfig);
    const shouldBeDefault = existingConfigs.length === 0;
    const newConfig: VaultConfig = {
      id: vaultId,
      alias,
      kind,
      path: targetPath,
      isDefault: shouldBeDefault,
      ...(resolvedVcs ? { vcs: resolvedVcs } : {}),
      ...(cleanRemoteUrl ? { remoteUrl: cleanRemoteUrl } : {}),
      ...(sshAuthMode ? { sshAuthMode } : {}),
      ...(sshKeyPath ? { sshKeyPath } : {}),
      ...(kind === 'gopass' ? { legacyStoreAlias: alias } : {}),
    };

    vaultRegistry.register(backend, {
      alias,
      isDefault: shouldBeDefault,
      vcs: resolvedVcs,
      path: targetPath,
      remoteUrl: cleanRemoteUrl,
      sshAuthMode,
    });
    persistVaultConfigs([...existingConfigs, newConfig]);

    if (options.writeReadme) {
      try {
        const readmeAdapter =
          kind === 'gopass'
            ? new GitSyncAdapter(undefined, vcsOpts)
            : await createVcsSyncAdapter({
                repoPath: targetPath,
                preferredVcs: resolvedVcs,
                sshKeyPath,
              });
        await writeVaultReadme({
          repoPath: targetPath,
          alias,
          kind,
          vcs: resolvedVcs,
          remoteUrl: cleanRemoteUrl,
          overwrite: Boolean(options.overwriteReadme),
          commit: true,
          vcsAdapter: readmeAdapter,
        });
      } catch (err) {
        console.warn(`Failed to write README.md after creating vault '${vaultId}':`, err);
      }
    }

    if (cleanRemoteUrl && options.pushOnCreate) {
      await vaultRegistry.sync(vaultId).catch((err) => {
        console.warn(`Initial push failed after creating vault '${vaultId}':`, err);
      });
    }

    return findVaultDescriptor(vaultId)!;
  });

  ipcMain.handle('vault:mount', async (_, options: MountVaultOptions): Promise<VaultDescriptor> => {
    const alias = (options?.alias || '').trim();
    const rawMountPath = (options?.path || '').trim();
    const kind = options?.kind;
    if (!alias) {
      throw new Error('Vault alias is required.');
    }
    if (!rawMountPath) {
      throw new Error('Vault directory path is required.');
    }
    if (kind !== 'void-native' && kind !== 'age-git' && kind !== 'gopass') {
      throw new Error(`Unsupported vault kind: ${String(kind)}`);
    }

    const mountPath = assertApprovedVaultDirectory(rawMountPath);
    const vaultId = slugifyVaultId(alias);
    if (vaultRegistry.has(vaultId)) {
      throw new Error(`A vault with ID '${vaultId}' is already mounted.`);
    }

    let stats;
    try {
      stats = await fsPromises.stat(mountPath);
    } catch {
      throw new Error(`Vault directory does not exist: "${mountPath}".`);
    }
    if (!stats.isDirectory()) {
      throw new Error(`Vault path is not a directory: "${mountPath}".`);
    }

    if (kind === 'void-native') {
      const [hasHeader, hasIndex] = await Promise.all([
        pathExists(path.join(mountPath, 'vault.json')),
        pathExists(path.join(mountPath, 'index.age')),
      ]);
      if (!hasHeader || !hasIndex) {
        throw new Error(
          'Directory does not look like a Void Native vault (expected vault.json and index.age).'
        );
      }
    } else if (kind === 'age-git') {
      const [hasRecipients, hasGit, hasJj] = await Promise.all([
        pathExists(path.join(mountPath, AGE_RECIPIENTS_FILENAME)),
        pathExists(path.join(mountPath, '.git')),
        pathExists(path.join(mountPath, '.jj')),
      ]);
      if (!hasRecipients && !hasGit && !hasJj) {
        throw new Error(
          'Directory does not look like an Age Git vault (expected .age-recipients, .git, or .jj).'
        );
      }
    }

    let resolvedVcs: VcsKind | undefined = options.vcs;
    if (kind !== 'gopass') {
      const vcsAdapter = await createVcsSyncAdapter({
        repoPath: mountPath,
        preferredVcs: options.vcs,
      });
      resolvedVcs = vcsAdapter.kind;
    }

    const existingConfigs = getEffectiveVaultConfigs(currentConfig);
    const shouldBeDefault = existingConfigs.length === 0;
    const newConfig: VaultConfig = {
      id: vaultId,
      alias,
      kind,
      path: mountPath,
      isDefault: shouldBeDefault,
      ...(options.readOnly ? { readOnly: true } : {}),
      ...(resolvedVcs ? { vcs: resolvedVcs } : {}),
      ...(kind === 'gopass' ? { legacyStoreAlias: alias } : {}),
    };

    const backend = createVaultBackendFromConfig(newConfig);
    vaultRegistry.register(backend, {
      alias,
      isDefault: shouldBeDefault,
      readOnly: options.readOnly,
      vcs: resolvedVcs,
      path: mountPath,
    });
    persistVaultConfigs([...existingConfigs, newConfig]);

    return findVaultDescriptor(vaultId)!;
  });

  ipcMain.handle('vault:unmount', async (_, vaultId: string): Promise<boolean> => {
    const existingConfigs = getEffectiveVaultConfigs(currentConfig);
    const targetConfig = existingConfigs.find((vc) => vc.id === vaultId);
    if (
      targetConfig?.kind === 'gopass' &&
      targetConfig.legacyStoreAlias &&
      targetConfig.legacyStoreAlias !== 'root' &&
      targetConfig.legacyStoreAlias !== 'all'
    ) {
      try {
        await removeMount(targetConfig.legacyStoreAlias);
      } catch (err) {
        console.warn(`Failed to remove gopass mount '${targetConfig.legacyStoreAlias}' (may already be absent):`, err);
      }
    }
    const removed = vaultRegistry.unmount(vaultId);
    detectedRemoteCache.delete(vaultId);
    const remaining = existingConfigs.filter((vc) => vc.id !== vaultId);
    if (remaining.length !== existingConfigs.length) {
      const hasDefault = remaining.some((vc) => vc.isDefault);
      const updated = !hasDefault && remaining.length > 0
        ? remaining.map((vc, idx) => ({ ...vc, isDefault: idx === 0 }))
        : remaining;
      persistVaultConfigs(updated);
    }
    return removed;
  });

  ipcMain.handle('vault:set-default', async (_, vaultId: string): Promise<void> => {
    vaultRegistry.setDefault(vaultId);
    const existingConfigs = getEffectiveVaultConfigs(currentConfig);
    const updated = existingConfigs.map((vc) => ({
      ...vc,
      isDefault: vc.id === vaultId,
    }));
    persistVaultConfigs(updated);
  });

  ipcMain.handle('vault:identities', async (): Promise<IdentityInventory> => {
    await refreshProcessPath();
    const [binaryInfo, ageIdentities, ageHealth, plugins, gpgCheck, gpgSecretColon, posture] =
      await Promise.all([
        sharedAgeCryptoProvider.detectBinary(true).catch(() => ({ available: false, supportsPQ: false } as const)),
        sharedAgeCryptoProvider.listIdentities().catch(() => []),
        sharedAgeCryptoProvider.healthCheck().catch(() => ({ checks: [] })),
        detectAgePlugins().catch(() => []),
        openPgpCryptoProvider.checkGpg().catch(() => ({ available: false, publicKeyCount: 0, secretKeyCount: 0 })),
        execReadOnlyText('gpg', ['--list-secret-keys', '--with-colons']),
        runSecurityPostureAudit(currentConfig, { refreshPath: async () => {} }).catch(() => null),
      ]);

    const touchPolicy = posture?.yubikey
      ? {
          dec: posture.yubikey.dec,
          sig: posture.yubikey.sig,
          aut: posture.yubikey.aut,
          detected: posture.yubikey.detected,
          ykmanAvailable: posture.yubikey.ykmanAvailable,
        }
      : undefined;
    const recipientCount = posture?.recipientCount ?? null;
    const gpgKeys = gpgSecretColon
      ? parseGpgKeyInspections(gpgSecretColon, { touchPolicy, recipientCount })
      : [];

    return {
      age: {
        available: binaryInfo.available,
        ...('binary' in binaryInfo && binaryInfo.binary ? { binary: binaryInfo.binary } : {}),
        ...('version' in binaryInfo && binaryInfo.version ? { version: binaryInfo.version } : {}),
        supportsPQ: binaryInfo.supportsPQ,
        identities: ageIdentities,
        plugins,
        checks: ageHealth.checks || [],
        yubikeyPqCaveat: YUBIKEY_PQ_CAVEAT,
      },
      gpg: {
        available: gpgCheck.available,
        ...('version' in gpgCheck && gpgCheck.version ? { version: gpgCheck.version } : {}),
        recipientCount,
        ...(touchPolicy ? { touchPolicy } : {}),
        keys: gpgKeys,
        cliCommands: buildGpgCliSuggestions({
          recipientCount,
          touchPolicy,
          keyId: gpgKeys[0]?.keyId,
        }),
      },
    };
  });

  ipcMain.handle('vault:add-recipient', async (_, vaultId: string, recipientStr: string): Promise<RecipientInfo[]> => {
    const desc = findVaultDescriptor(vaultId);
    if (!desc) {
      throw new Error(`Vault not found: ${vaultId}`);
    }
    if (desc.kind === 'gopass') {
      throw new Error(
        'GPG/gopass recipients are read-only in Void. Run `gopass recipients add <key-id>` in your terminal.'
      );
    }
    if (!desc.path) {
      throw new Error(`Vault '${vaultId}' does not have a filesystem path configured.`);
    }
    const parsed = parseAgeRecipient(recipientStr);
    if (!parsed) {
      throw new Error(`Invalid age recipient: "${recipientStr}"`);
    }

    if (desc.kind === 'age-git') {
      const recipientsPath = path.join(desc.path, AGE_RECIPIENTS_FILENAME);
      const ageProvider = createVaultAgeProvider(undefined, { recipientsFilePath: recipientsPath });
      let current: RecipientInfo[] = [];
      try {
        current = await ageProvider.readRecipients(recipientsPath);
      } catch {
        current = [];
      }
      if (!current.some((r) => r.id === parsed.id)) {
        current.push(parsed);
      }
      await ageProvider.writeRecipients(recipientsPath, current);
      updateVaultConfigAndRegistryMeta(vaultId, { needsRotation: true });
      await commitVaultVcsBestEffort(desc.path, desc.vcs, 'void: update recipients');
      return current;
    }

    const updated = await updateVoidNativeRecipients(desc.path, (current) => {
      if (current.some((r) => r.id === parsed.id)) {
        return current;
      }
      return [...current, parsed];
    });
    updateVaultConfigAndRegistryMeta(vaultId, { needsRotation: true });
    await commitVaultVcsBestEffort(desc.path, desc.vcs, 'void: update recipients');
    return updated;
  });

  ipcMain.handle('vault:remove-recipient', async (_, vaultId: string, recipientId: string): Promise<RecipientInfo[]> => {
    const desc = findVaultDescriptor(vaultId);
    if (!desc) {
      throw new Error(`Vault not found: ${vaultId}`);
    }
    if (desc.kind === 'gopass') {
      throw new Error(
        'GPG/gopass recipients are read-only in Void. Run `gopass recipients rm <key-id>` in your terminal.'
      );
    }
    if (!desc.path) {
      throw new Error(`Vault '${vaultId}' does not have a filesystem path configured.`);
    }

    if (desc.kind === 'age-git') {
      const recipientsPath = path.join(desc.path, AGE_RECIPIENTS_FILENAME);
      const ageProvider = createVaultAgeProvider(undefined, { recipientsFilePath: recipientsPath });
      const current = await ageProvider.readRecipients(recipientsPath);
      const next = current.filter((r) => r.id !== recipientId);
      if (next.length === 0) {
        throw new Error('Cannot remove the last remaining recipient from a vault (lockout protection).');
      }
      await ageProvider.writeRecipients(recipientsPath, next);
      updateVaultConfigAndRegistryMeta(vaultId, { needsRotation: true });
      await commitVaultVcsBestEffort(desc.path, desc.vcs, 'void: update recipients');
      return next;
    }

    const updated = await updateVoidNativeRecipients(desc.path, (current) =>
      current.filter((r) => r.id !== recipientId)
    );
    updateVaultConfigAndRegistryMeta(vaultId, { needsRotation: true });
    await commitVaultVcsBestEffort(desc.path, desc.vcs, 'void: update recipients');
    return updated;
  });

  ipcMain.handle('vault:rotate-recipients', async (_, vaultId: string): Promise<RotateRecipientsResult> => {
    const desc = findVaultDescriptor(vaultId);
    if (!desc) {
      throw new Error(`Vault not found: ${vaultId}`);
    }
    if (desc.kind === 'gopass') {
      throw new Error(
        'GPG/gopass key rotation is read-only in Void. Run `gopass recipients update` in your terminal.'
      );
    }
    const backend = vaultRegistry.get(vaultId);
    const recipients = await backend.getRecipients();
    if (recipients.length === 0) {
      throw new Error(`No recipients configured for vault '${vaultId}'. Add at least one recipient first.`);
    }

    const ctx: AccessContext = { caller: 'identity-manager', userInitiated: true };
    const entries = await backend.list();
    let rotatedEntries = 0;
    let binaryEntries = 0;

    for (const summary of entries) {
      const entry = await backend.get(summary.id, ctx);
      const logicalId = entry.path || entry.id;
      const isStandaloneAgeGitBinary =
        desc.kind === 'age-git' &&
        desc.path &&
        entry.type === 'binary' &&
        !(await pathExists(path.join(desc.path, `${logicalId}.age`)));

      if (!isStandaloneAgeGitBinary) {
        await backend.put(entry, ctx);
      }

      if (entry.type === 'binary' || entry.attachmentRef) {
        binaryEntries += 1;
        let combined: Buffer | null = null;
        let uploadCopy: Buffer | null = null;
        try {
          const stream = await backend.readBinaryStream(summary.id, ctx);
          combined = await readStreamIntoLimitedBuffer(stream, MAX_BINARY_SECRET_SIZE_BYTES);
          uploadCopy = Buffer.from(combined);
          await backend.writeBinaryStream(logicalId, Readable.from([uploadCopy]), ctx);
        } finally {
          if (combined) {
            combined.fill(0);
          }
          if (uploadCopy) {
            uploadCopy.fill(0);
          }
        }
      }
      rotatedEntries += 1;
    }

    if (rotatedEntries === entries.length) {
      updateVaultConfigAndRegistryMeta(vaultId, { needsRotation: false });
    }
    if (desc.path) {
      await commitVaultVcsBestEffort(desc.path, desc.vcs, 'void: rotate recipients');
    }

    return {
      ok: true,
      rotatedEntries,
      binaryEntries,
      recipients,
    };
  });

  const evaluateIdentityTokenForMigration = async (
    identityFileToken: string | undefined,
    recipients: RecipientInfo[],
    plugins: AgePluginInfo[]
  ): Promise<{ check: MigrationIdentityCheckInput; filePath?: string }> => {
    if (!identityFileToken || typeof identityFileToken !== 'string' || !identityFileToken.trim()) {
      return { check: { provided: false } };
    }
    let filePath: string;
    try {
      // Do NOT release the token here: the user runs preflight first and migration second.
      filePath = fileTokenStore.resolvePath(identityFileToken.trim());
    } catch (err) {
      return {
        check: {
          provided: true,
          readable: false,
          error: err instanceof Error ? err.message : 'Invalid or expired identity file selection.',
        },
      };
    }

    if (AGE_SECRET_KEY_LINE_RE.test(filePath.trim()) || CONTROL_CHAR_LINE_RE.test(filePath)) {
      return {
        check: {
          provided: true,
          readable: false,
          error: 'Invalid identity file path.',
        },
      };
    }

    const inspected = await inspectIdentityFile(filePath);
    if (!inspected.ok) {
      return {
        check: {
          provided: true,
          fileName: inspected.fileName,
          readable: false,
          error: inspected.error || 'Selected identity file could not be read.',
        },
      };
    }

    const recipientSet = new Set(recipients.map((r) => r.id.trim().toLowerCase()));
    const matchesTargetRecipient = inspected.derivedRecipients.some((r) =>
      recipientSet.has(r.trim().toLowerCase())
    );
    const pluginInfo = inspected.pluginName
      ? plugins.find((p) => p.name === inspected.pluginName)
      : undefined;
    const missingPlugin = pluginInfo && !pluginInfo.available ? pluginInfo.binary : undefined;
    const requiresInteractivePlugin = inspected.requiresInteractivePlugin
      ? pluginInfo?.binary || `age-plugin-${inspected.pluginName || 'hardware'}`
      : undefined;

    return {
      filePath,
      check: {
        provided: true,
        fileName: inspected.fileName,
        readable: true,
        derivedRecipients: inspected.derivedRecipients,
        matchesTargetRecipient,
        ...(missingPlugin ? { missingPlugin } : {}),
        ...(requiresInteractivePlugin ? { requiresInteractivePlugin } : {}),
      },
    };
  };

  ipcMain.handle(
    'vault:generate-age-pq-key',
    async (event, req: GenerateAgePqKeyRequest): Promise<GenerateAgePqKeyResult> => {
      const kind = req?.kind;
      if (kind !== 'primary' && kind !== 'recovery') {
        return { ok: false, kind: 'primary', error: 'Invalid key generation kind.' };
      }

      await refreshProcessPath();
      const ageInfo = await sharedAgeCryptoProvider.detectBinary(true);
      if (!ageInfo.available || !ageInfo.supportsPQ) {
        return {
          ok: false,
          kind,
          error:
            'age v1.3+ (with age-keygen) is required to generate post-quantum keys. Click Install/Upgrade age first.',
        };
      }

      const win = BrowserWindow.fromWebContents(event.sender);
      if (!win) {
        return { ok: false, kind, error: 'Unable to open save dialog without an active window.' };
      }

      const rawSlug = (req.vaultAlias || 'void')
        .toLowerCase()
        .replace(/[^a-z0-9-_]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 40);
      const slug = rawSlug || 'void';

      let generated: Awaited<ReturnType<typeof generateAgePqKeypair>>;
      try {
        generated = await generateAgePqKeypair();
      } catch (err) {
        return {
          ok: false,
          kind,
          error: err instanceof Error ? err.message : String(err),
        };
      }

      try {
        let defaultPath: string;
        let title: string;
        if (kind === 'primary') {
          const keysDir = path.join(app.getPath('userData'), 'keys');
          await fsPromises.mkdir(keysDir, { recursive: true, mode: 0o700 });
          defaultPath = path.join(keysDir, `${slug}-primary.agekey`);
          title = 'Save Primary Age PQ Identity Key';
        } else {
          defaultPath = `${slug}-offline-recovery.agekey.txt`;
          title = 'Save Offline Recovery Key (Store on USB or Offline Backup)';
        }

        const saveResult = await dialog.showSaveDialog(win, {
          title,
          defaultPath,
          filters: [{ name: 'age Key Files', extensions: ['agekey', 'txt'] }],
        });

        if (saveResult.canceled || !saveResult.filePath) {
          return { ok: false, canceled: true, kind };
        }

        const content =
          kind === 'primary'
            ? formatPrimaryKeyFile({
                recipient: generated.recipient,
                secretKey: generated.secretKey,
                vaultAlias: slug,
                createdAt: generated.createdAt,
              })
            : formatOfflineRecoveryKit({
                recipient: generated.recipient,
                secretKey: generated.secretKey,
                vaultAlias: slug,
                createdAt: generated.createdAt,
              });

        await writeKeyFileAtomic(saveResult.filePath, content);
        const locationKey = computeLocationKey(saveResult.filePath);

        if (kind === 'primary') {
          const tokenInfo = fileTokenStore.registerFile(saveResult.filePath);
          return {
            ok: true,
            kind,
            recipient: generated.recipient,
            fileName: tokenInfo.name,
            fileToken: tokenInfo.token,
            locationKey,
          };
        }

        return {
          ok: true,
          kind,
          recipient: generated.recipient,
          fileName: path.basename(saveResult.filePath),
          locationKey,
        };
      } catch (err) {
        return {
          ok: false,
          kind,
          error: err instanceof Error ? err.message : String(err),
        };
      } finally {
        generated.secretKey = '';
      }
    }
  );

  ipcMain.handle(
    'vault:inspect-identity-token',
    async (_, token: string): Promise<IdentityFileInspectionResult> => {
      assertNonEmptyString(token, 'token');
      // Do NOT release the token here; the caller still needs it for preflight and migration.
      await refreshProcessPath();
      const filePath = fileTokenStore.resolvePath(token);
      return inspectIdentityFile(filePath);
    }
  );

  ipcMain.handle('vault:migration-preflight', async (_, req: MigrationPreflightIpcRequest) => {
    const source = vaultRegistry.get(req.sourceVaultId);
    const sourceDesc = findVaultDescriptor(req.sourceVaultId);
    const validatedTargetPath = assertApprovedVaultDirectory(req.targetPath);

    const parsedRecipients: RecipientInfo[] = [];
    const seenRecipientIds = new Set<string>();
    const invalidLines: string[] = [];
    for (const raw of req.recipients || []) {
      const trimmed = typeof raw === 'string' ? raw.trim() : '';
      if (!trimmed || trimmed.startsWith('#')) {
        continue;
      }
      const r = parseAgeRecipient(trimmed);
      if (!r) {
        invalidLines.push(trimmed);
        continue;
      }
      if (!seenRecipientIds.has(r.id)) {
        seenRecipientIds.add(r.id);
        parsedRecipients.push(r);
      }
    }

    await refreshProcessPath();
    const [ageInfo, plugins, sourceYubiKeyPolicies] = await Promise.all([
      sharedAgeCryptoProvider.detectBinary(true).catch(() => ({ available: false, supportsPQ: false } as const)),
      detectAgePlugins().catch(() => [] as AgePluginInfo[]),
      source.kind === 'gopass'
        ? probeYubiKeyTouchPolicies().catch(() => null)
        : Promise.resolve(null),
    ]);
    const { check: identityCheck } = await evaluateIdentityTokenForMigration(
      req.identityFileToken,
      parsedRecipients,
      plugins
    );

    const summary = await runMigrationPreflight({
      source,
      sourcePath: sourceDesc?.path,
      targetPath: validatedTargetPath,
      targetKind: req.targetKind ?? 'void-native',
      preferredVcs: req.vcs,
      recipients: parsedRecipients,
      hasBackupRecipientConfirmed: req.hasBackupRecipientConfirmed,
      inPlaceRequested: req.inPlaceRequested,
      ageStatus: {
        available: ageInfo.available,
        ...('version' in ageInfo && ageInfo.version ? { version: ageInfo.version } : {}),
        supportsPQ: ageInfo.supportsPQ,
        plugins,
      },
      identityCheck,
      ...(source.kind === 'gopass' ? { sourceYubiKeyPolicies } : {}),
    });

    if (invalidLines.length > 0) {
      const invalidCheck: MigrationPreflightCheck = {
        id: 'invalid-recipients',
        severity: 'fail',
        message: `Found ${invalidLines.length} invalid age recipient line(s): ${invalidLines
          .slice(0, 3)
          .map((line) => `"${line}"`)
          .join(', ')}.`,
      };
      summary.checks.push(invalidCheck);
      summary.blockers.push(invalidCheck.message);
      summary.ok = false;
    }

    return summary;
  });

  ipcMain.handle('vault:migration-run', async (_, req: MigrationRunIpcRequest): Promise<MigrationRunIpcResponse> => {
    const source = vaultRegistry.get(req.sourceVaultId);
    const sourceDesc = findVaultDescriptor(req.sourceVaultId);
    const targetAlias = (req.targetAlias || '').trim();
    const rawTargetPath = (req.targetPath || '').trim();
    const targetKind = req.targetKind || 'void-native';
    const targetVaultId = slugifyVaultId(targetAlias);

    if (vaultRegistry.has(targetVaultId)) {
      throw new Error(`A vault with ID '${targetVaultId}' is already mounted.`);
    }

    const targetPath = assertApprovedVaultDirectory(rawTargetPath);
    const recipients = parseRecipientStrings(req.recipients || []);
    await refreshProcessPath();
    const [ageInfo, plugins] = await Promise.all([
      sharedAgeCryptoProvider.detectBinary(true).catch(() => ({ available: false, supportsPQ: false } as const)),
      detectAgePlugins().catch(() => [] as AgePluginInfo[]),
    ]);
    const { check: identityCheck, filePath: identityFilePath } =
      await evaluateIdentityTokenForMigration(req.identityFileToken, recipients, plugins);

    const preflight = await runMigrationPreflight({
      source,
      sourcePath: sourceDesc?.path,
      targetPath,
      targetKind,
      preferredVcs: req.vcs,
      recipients,
      hasBackupRecipientConfirmed: req.hasBackupRecipientConfirmed,
      ageStatus: {
        available: ageInfo.available,
        ...('version' in ageInfo && ageInfo.version ? { version: ageInfo.version } : {}),
        supportsPQ: ageInfo.supportsPQ,
        plugins,
      },
      identityCheck,
    });
    if (!preflight.ok) {
      throw new Error(preflight.blockers.join(' '));
    }

    if (!identityFilePath) {
      throw new Error(
        'A primary decryption identity file is required to verify SHA-256 parity during migration.'
      );
    }

    let postMigrationIdentityPath: string | undefined;
    if (req.postMigrationIdentityFileToken && typeof req.postMigrationIdentityFileToken === 'string' && req.postMigrationIdentityFileToken.trim()) {
      postMigrationIdentityPath = fileTokenStore.resolvePath(req.postMigrationIdentityFileToken);
    }

    const stagingPath = `${targetPath}.void-migrating-${randomBytes(6).toString('hex')}`;
    let stagingPromoted = false;
    await fsPromises.mkdir(stagingPath, { recursive: true });
    const vcsAdapter = await createVcsSyncAdapter({ preferredVcs: req.vcs });
    const resolvedVcs = vcsAdapter.kind;
    const identityConfig = { identityPaths: [identityFilePath] };

    let stagingBackend: AgeGitBackend | VoidNativeBackend;
    if (targetKind === 'age-git') {
      const recipientsPath = path.join(stagingPath, AGE_RECIPIENTS_FILENAME);
      const ageProvider = createVaultAgeProvider(identityConfig, {
        recipientsFilePath: recipientsPath,
      });
      await ageProvider.writeRecipients(recipientsPath, recipients);
      const ageBackend = new AgeGitBackend({
        id: targetVaultId,
        repoPath: stagingPath,
        cryptoProvider: ageProvider,
        vcsAdapter,
        fallbackVcsAdapter: new GitSyncAdapter(),
        preferredVcs: resolvedVcs,
        autoCommit: false,
      });
      await ageBackend.init({ preferredVcs: resolvedVcs });
      stagingBackend = ageBackend;
    } else {
      await writeVoidNativeHeader(stagingPath, recipients);
      const nativeBackend = new VoidNativeBackend({
        id: targetVaultId,
        repoPath: stagingPath,
        cryptoProvider: createVaultAgeProvider(identityConfig),
        vcsAdapter,
        fallbackVcsAdapter: new GitSyncAdapter(),
        preferredVcs: resolvedVcs,
        autoCommit: false,
        cryptoSuite: DEFAULT_CRYPTO_SUITE,
        loadTrustedPolicies: () => loadTrustedPoliciesForVault(targetVaultId),
        saveTrustedPolicies: (policies) => saveTrustedPoliciesForVault(targetVaultId, policies),
      });
      await nativeBackend.init({ preferredVcs: resolvedVcs });
      stagingBackend = nativeBackend;
    }

    // Clean up any abandoned staging session before starting a fresh migration run.
    await cleanupPendingMigrationSession();

    const controller = new AbortController();
    activeMigrationController = controller;

    const progressEmitter = createMigrationProgressEmitter();
    const emitMigrationProgress = progressEmitter.emit;

    const usedStrategy = req.touchStrategy || 'direct';
    const adminPin = typeof req.yubikeyAdminPin === 'string' ? req.yubikeyAdminPin : '';
    const expectHardwareTouch =
      source.kind === 'gopass' &&
      (usedStrategy === 'cached-burst' ||
        usedStrategy === 'manual-tap' ||
        (usedStrategy === 'auto-cache' && adminPin.length > 0));
    let touchPolicyChanged = false;
    let touchPolicyRestored = false;
    let touchRestoreError: string | undefined;
    let ephemeralGpgEnv: EphemeralGpgBackupEnv | null = null;
    let effectiveSource = source;
    const prevTouchControllerPolicy = hardwareTouchController.getPolicy();

    try {
      // Optional migration acceleration: temporary auto-cache OR isolated offline backup key
      if (source.kind === 'gopass' && usedStrategy === 'auto-cache') {
        const currentPolicies = await probeYubiKeyTouchPolicies().catch(() => null);
        if (currentPolicies?.detected && currentPolicies.dec === 'on') {
          const targetPolicy = adminPin.length > 0 ? 'cached' : 'off';
          const expectedMethod = adminPin.length > 0 ? 'ykman' : 'scdaemon';
          currentConfig = {
            ...currentConfig,
            pending_migration_touch_restore: {
              slot: 'dec',
              previousPolicy: 'on',
              downgradedAt: Date.now(),
              method: expectedMethod,
            },
          };
          saveConfig(currentConfig);
          broadcastConfigChanged();

          const toggleRes = await setMigrationDecTouchPolicy(targetPolicy, { adminPin });
          if (!toggleRes.ok) {
            currentConfig = { ...currentConfig, pending_migration_touch_restore: null };
            saveConfig(currentConfig);
            broadcastConfigChanged();
            throw new Error(toggleRes.error || 'Failed to temporarily adjust YubiKey touch policy.');
          }
          touchPolicyChanged = true;
          currentConfig = {
            ...currentConfig,
            pending_migration_touch_restore: {
              slot: 'dec',
              previousPolicy: 'on',
              downgradedAt: currentConfig.pending_migration_touch_restore?.downgradedAt || Date.now(),
              method: toggleRes.method,
            },
          };
          saveConfig(currentConfig);
          broadcastConfigChanged();
          hardwareTouchController.setPolicy(toggleRes.appliedPolicy);
        }
      } else if (source.kind === 'gopass' && usedStrategy === 'backup-key') {
        if (!req.backupGpgKeyToken || typeof req.backupGpgKeyToken !== 'string' || !req.backupGpgKeyToken.trim()) {
          throw new Error('An offline GPG backup key file must be selected for backup-key migration.');
        }
        const backupKeyPath = fileTokenStore.resolvePath(req.backupGpgKeyToken);
        const sourceCfg = getEffectiveVaultConfigs(currentConfig).find((vc) => vc.id === req.sourceVaultId);
        const storePrefix =
          sourceCfg?.legacyStoreAlias &&
          sourceCfg.legacyStoreAlias !== 'root' &&
          sourceCfg.legacyStoreAlias !== 'all'
            ? sourceCfg.legacyStoreAlias
            : undefined;
        ephemeralGpgEnv = await createEphemeralGpgBackupEnv(backupKeyPath, {
          pinentryProgram:
            currentConfig.pinentry?.enabled && currentConfig.pinentry?.binary_path
              ? currentConfig.pinentry.binary_path
              : undefined,
        });
        effectiveSource = new GopassBackend({
          id: source.id,
          storePath: sourceDesc?.path || sourceCfg?.path || undefined,
          storePrefix,
          envOverrides: { GNUPGHOME: ephemeralGpgEnv.gnupgHome },
        });
        hardwareTouchController.setPolicy('off');
      }

      const rawResult = await runVaultMigration({
        source: effectiveSource,
        target: stagingBackend,
        targetPath: stagingPath,
        recipients,
        hasBackupRecipientConfirmed: req.hasBackupRecipientConfirmed,
        folderPrefixes: req.folderPrefixes,
        expectHardwareTouch,
        signal: controller.signal,
        ctx: { caller: 'migration-wizard', userInitiated: true },
        onProgress: emitMigrationProgress,
      });

      const baseSession: PendingMigrationSession = {
        sessionId: randomBytes(8).toString('hex'),
        stagingPath,
        stagingBackend,
        sourceVaultId: req.sourceVaultId,
        source,
        sourceDesc,
        targetVaultId,
        targetAlias,
        targetPath,
        targetKind,
        resolvedVcs,
        recipients,
        identityFilePath,
        identityFileToken: req.identityFileToken,
        postMigrationIdentityPath,
        postMigrationIdentityFileToken: req.postMigrationIdentityFileToken,
        failedEntryIds: Array.from(
          new Set([
            ...rawResult.errors.map((e) => e.id || e.path),
            ...rawResult.mismatches.map((m) => m.id || m.path),
          ].filter(Boolean))
        ),
        totalEntries: rawResult.totalEntries,
        migratedEntries: rawResult.migratedEntries,
        binaryEntries: rawResult.binaryEntries,
        sourceEntryDigests: rawResult.sourceEntryDigests ?? [],
        targetEntryDigests: rawResult.targetEntryDigests ?? [],
        usedStrategy,
        expectHardwareTouch,
        ...(req.remoteUrl?.trim() ? { remoteUrl: validateRemoteUrl(req.remoteUrl) } : {}),
        ...(req.sshAuthMode ? { sshAuthMode: req.sshAuthMode } : {}),
        ...(req.sshKeyPath?.trim() ? { sshKeyPath: req.sshKeyPath.trim() } : {}),
        ...(req.pushAfterMigration ? { pushAfterMigration: true } : {}),
        ...(req.writeReadme ? { writeReadme: true } : {}),
        ...(req.overwriteReadme ? { overwriteReadme: true } : {}),
      };

      let targetVault: VaultDescriptor | undefined;
      let retainStaging = false;

      if (rawResult.ok && !rawResult.cancelled) {
        emitMigrationProgress({
          total: rawResult.totalEntries,
          completed: rawResult.migratedEntries,
          currentPath: '',
          failed: rawResult.errors.length,
          binaryEntries: rawResult.binaryEntries,
          status: 'migrating',
          phase: 'Committing new Age PQ vault…',
          phaseKind: 'committing',
        });
        targetVault = await promoteStagedMigration(baseSession);
        stagingPromoted = true;
      } else if (
        !rawResult.cancelled &&
        rawResult.migratedEntries > 0 &&
        baseSession.failedEntryIds.length > 0
      ) {
        // Retain staged vault in memory/disk so the user can retry only failed entries without duplicates.
        pendingMigrationSession = baseSession;
        retainStaging = true;
        stagingPromoted = true;
      }

      // Restore YubiKey touch policy before returning so the final summary reflects exact restore state.
      if (touchPolicyChanged) {
        emitMigrationProgress({
          total: rawResult.totalEntries,
          completed: rawResult.migratedEntries,
          currentPath: '',
          failed: rawResult.errors.length,
          binaryEntries: rawResult.binaryEntries,
          status: 'migrating',
          phase: 'Restoring YubiKey touch protection…',
          phaseKind: 'restoring-yubikey',
        });
        const restoreRes = await setMigrationDecTouchPolicy('on', { adminPin });
        const verified = await probeYubiKeyTouchPolicies().catch(() => null);
        if (restoreRes.ok && (!verified?.detected || verified.dec === 'on' || verified.dec === 'fixed')) {
          touchPolicyRestored = true;
          currentConfig = { ...currentConfig, pending_migration_touch_restore: null };
          saveConfig(currentConfig);
          broadcastConfigChanged();
          hardwareTouchController.setPolicy('on');
        } else {
          touchPolicyRestored = false;
          touchRestoreError =
            restoreRes.error ||
            (verified?.detected
              ? `Expected YubiKey touch policy "on", but detected "${verified.dec}".`
              : 'Could not verify YubiKey touch policy was restored to "on".');
        }
        touchPolicyChanged = false;
      }

      const finalResult = {
        ...rawResult,
        usedStrategy,
        targetCommitted: rawResult.ok && !rawResult.cancelled,
        ...(retainStaging
          ? {
              retryableSessionId: baseSession.sessionId,
              stagedEntryCount: baseSession.migratedEntries,
            }
          : {}),
        ...(touchPolicyRestored || touchRestoreError
          ? {
              touchPolicyChanged: true,
              touchPolicyRestored,
              ...(touchRestoreError ? { touchRestoreError } : {}),
            }
          : {}),
      };

      if (rawResult.ok && !rawResult.cancelled) {
        return {
          result: finalResult,
          targetVault,
        };
      }
      return { result: finalResult };
    } finally {
      progressEmitter.clearFlash();
      if (touchPolicyChanged) {
        try {
          const restoreRes = await setMigrationDecTouchPolicy('on', { adminPin });
          const verified = await probeYubiKeyTouchPolicies().catch(() => null);
          if (restoreRes.ok && (!verified?.detected || verified.dec === 'on' || verified.dec === 'fixed')) {
            currentConfig = { ...currentConfig, pending_migration_touch_restore: null };
            saveConfig(currentConfig);
            broadcastConfigChanged();
            hardwareTouchController.setPolicy('on');
          }
        } catch {
          // Leave pending_migration_touch_restore persisted for crash recovery banner.
        }
      } else if (usedStrategy === 'backup-key') {
        hardwareTouchController.setPolicy(prevTouchControllerPolicy);
      }
      if (ephemeralGpgEnv) {
        await ephemeralGpgEnv.cleanup().catch(() => {});
      }
      if (req.backupGpgKeyToken) {
        fileTokenStore.release(req.backupGpgKeyToken);
      }
      if (activeMigrationController === controller) {
        activeMigrationController = null;
      }
      if (!stagingPromoted) {
        await fsPromises.rm(stagingPath, { recursive: true, force: true }).catch(() => {});
      }
    }
  });

  ipcMain.handle(
    'vault:migration-retry-failed',
    async (_, req: MigrationRetryFailedIpcRequest): Promise<MigrationRunIpcResponse> => {
      const session = pendingMigrationSession;
      if (!session || session.sessionId !== req?.sessionId) {
        throw new Error('No pending migration session found to retry. Please start a new migration.');
      }
      if (session.failedEntryIds.length === 0) {
        throw new Error('No failed entries remain in this migration session.');
      }

      const controller = new AbortController();
      activeMigrationController = controller;
      const progressEmitter = createMigrationProgressEmitter();
      const emitMigrationProgress = progressEmitter.emit;

      try {
        const retryRes = await runVaultMigration({
          source: session.source,
          target: session.stagingBackend,
          targetPath: session.stagingPath,
          recipients: session.recipients,
          onlyEntryIds: session.failedEntryIds,
          expectHardwareTouch: session.expectHardwareTouch,
          signal: controller.signal,
          ctx: { caller: 'migration-wizard-retry', userInitiated: true },
          onProgress: emitMigrationProgress,
        });

        const sourceMap = new Map(session.sourceEntryDigests.map((d) => [d.path, d.hash]));
        for (const d of retryRes.sourceEntryDigests ?? []) {
          sourceMap.set(d.path, d.hash);
        }
        const targetMap = new Map(session.targetEntryDigests.map((d) => [d.path, d.hash]));
        for (const d of retryRes.targetEntryDigests ?? []) {
          targetMap.set(d.path, d.hash);
        }

        const mergedSourceDigests = Array.from(sourceMap.entries()).map(([p, hash]) => ({ path: p, hash }));
        const mergedTargetDigests = Array.from(targetMap.entries()).map(([p, hash]) => ({ path: p, hash }));
        const sourceDigest = computeAggregateDigest(mergedSourceDigests);
        const targetDigest = computeAggregateDigest(mergedTargetDigests);

        session.sourceEntryDigests = mergedSourceDigests;
        session.targetEntryDigests = mergedTargetDigests;
        session.migratedEntries += retryRes.migratedEntries;
        session.binaryEntries += retryRes.binaryEntries;

        const remainingFailedIds = Array.from(
          new Set(
            [
              ...retryRes.errors.map((e) => e.id || e.path),
              ...retryRes.mismatches.map((m) => m.id || m.path),
            ].filter(Boolean)
          )
        );
        const allResolved =
          !retryRes.cancelled &&
          retryRes.errors.length === 0 &&
          retryRes.mismatches.length === 0 &&
          retryRes.migratedEntries === retryRes.totalEntries;

        if (allResolved) {
          emitMigrationProgress({
            total: session.totalEntries,
            completed: session.migratedEntries,
            currentPath: '',
            failed: 0,
            binaryEntries: session.binaryEntries,
            status: 'migrating',
            phase: 'Committing new Age PQ vault…',
            phaseKind: 'committing',
          });
          const targetVault = await promoteStagedMigration(session);
          pendingMigrationSession = null;
          return {
            result: {
              ok: true,
              totalEntries: session.totalEntries,
              migratedEntries: session.migratedEntries,
              binaryEntries: session.binaryEntries,
              verifiedParity: true,
              mismatches: [],
              cancelled: false,
              sourceDigest,
              targetDigest,
              errors: [],
              usedStrategy: session.usedStrategy,
              targetCommitted: true,
            },
            targetVault,
          };
        }

        // If cancelled mid-retry, keep any entries that still haven't been tried yet.
        session.failedEntryIds = retryRes.cancelled
          ? session.failedEntryIds
          : remainingFailedIds.length > 0
            ? remainingFailedIds
            : session.failedEntryIds;

        return {
          result: {
            ok: false,
            totalEntries: session.totalEntries,
            migratedEntries: session.migratedEntries,
            binaryEntries: session.binaryEntries,
            verifiedParity: false,
            mismatches: retryRes.mismatches,
            cancelled: retryRes.cancelled,
            sourceDigest,
            targetDigest,
            errors: retryRes.errors,
            usedStrategy: session.usedStrategy,
            retryableSessionId: session.sessionId,
            stagedEntryCount: session.migratedEntries,
            targetCommitted: false,
          },
        };
      } finally {
        progressEmitter.clearFlash();
        if (activeMigrationController === controller) {
          activeMigrationController = null;
        }
      }
    }
  );

  ipcMain.handle(
    'vault:migration-finalize-partial',
    async (_, req: MigrationSessionIpcRequest): Promise<MigrationFinalizePartialIpcResponse> => {
      const session = pendingMigrationSession;
      if (!session || session.sessionId !== req?.sessionId) {
        throw new Error('No pending migration session found to finalize.');
      }
      const targetVault = await promoteStagedMigration(session);
      const migratedEntries = session.migratedEntries;
      const totalEntries = session.totalEntries;
      pendingMigrationSession = null;
      return {
        ok: true,
        targetVault,
        migratedEntries,
        totalEntries,
      };
    }
  );

  ipcMain.handle(
    'vault:migration-discard-session',
    async (_, req?: MigrationSessionIpcRequest): Promise<boolean> => {
      await cleanupPendingMigrationSession(req?.sessionId);
      return true;
    }
  );

  ipcMain.handle(
    'vault:migration-restore-yubikey-touch',
    async (_, req?: { adminPin?: string }): Promise<{ ok: boolean; policy?: string; error?: string }> => {
      await refreshProcessPath();
      const adminPin = typeof req?.adminPin === 'string' ? req.adminPin : '';
      const restoreRes = await setMigrationDecTouchPolicy('on', { adminPin });
      const verified = await probeYubiKeyTouchPolicies().catch(() => null);
      if (restoreRes.ok && (!verified?.detected || verified.dec === 'on' || verified.dec === 'fixed')) {
        currentConfig = { ...currentConfig, pending_migration_touch_restore: null };
        saveConfig(currentConfig);
        broadcastConfigChanged();
        hardwareTouchController.setPolicy(verified?.detected ? verified.dec : 'on');
        return { ok: true, policy: verified?.detected ? verified.dec : 'on' };
      }
      return {
        ok: false,
        ...(verified?.detected ? { policy: verified.dec } : {}),
        error:
          restoreRes.error ||
          (verified?.detected
            ? `Expected touch policy "on", but detected "${verified.dec}".`
            : 'Failed to verify YubiKey touch policy restore.'),
      };
    }
  );

  ipcMain.handle('vault:migration-cancel', async (): Promise<boolean> => {
    if (activeMigrationController) {
      activeMigrationController.abort();
      return true;
    }
    return false;
  });

  ipcMain.handle('vault:yubikey-list', async (): Promise<YubiKeyListResult> => {
    await refreshProcessPath();
    return listYubiKeyAgeSlots();
  });

  ipcMain.handle(
    'vault:yubikey-use-existing',
    async (_, req: YubiKeyUseExistingRequest): Promise<YubiKeyUseExistingResult> => {
      try {
        await refreshProcessPath();
        const identitiesDir = path.join(app.getPath('userData'), 'identities');
        const exported = await exportYubiKeyIdentityStub({
          outputDir: identitiesDir,
          serial: req?.serial,
          slot: req?.slot,
          recipient: req?.recipient,
        });
        const tokenInfo = fileTokenStore.registerFile(exported.filePath);
        return {
          ok: true,
          recipient: exported.recipient,
          fileName: tokenInfo.name,
          fileToken: tokenInfo.token,
        };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
  );

  ipcMain.handle(
    'vault:yubikey-provision-start',
    async (_, req?: YubiKeyProvisionStartRequest): Promise<{ ok: boolean; error?: string }> => {
      if (activeYubiKeyProvisionSession) {
        activeYubiKeyProvisionSession.cancel();
        activeYubiKeyProvisionSession = null;
      }
      await refreshProcessPath();
      const gatekeeperIpcPath = getBundledGatekeeperIpcPath(app.isPackaged, process.resourcesPath);
      const identitiesDir = path.join(app.getPath('userData'), 'identities');

      const emit = (ev: YubiKeyProvisionEvent) => {
        if (dashboardWindow && !dashboardWindow.isDestroyed()) {
          dashboardWindow.webContents.send('vault:yubikey-provision-event', ev);
        }
      };

      const session = new YubiKeyProvisionSession({
        gatekeeperIpcPath,
        outputDir: identitiesDir,
        name: req?.name || 'Void PQ',
        onEvent: (ev) => {
          if (ev.type === 'completed' || ev.type === 'cancelled' || ev.type === 'error') {
            if (activeYubiKeyProvisionSession === session) {
              activeYubiKeyProvisionSession = null;
            }
          }
          emit(ev);
        },
        onStubCreated: async (filePath) => {
          const tokenInfo = fileTokenStore.registerFile(filePath);
          return tokenInfo.token;
        },
      });

      activeYubiKeyProvisionSession = session;
      session.start();
      return { ok: true };
    }
  );

  ipcMain.handle('vault:yubikey-provision-respond', async (_, value: string): Promise<boolean> => {
    if (!activeYubiKeyProvisionSession) {
      return false;
    }
    return activeYubiKeyProvisionSession.respond(typeof value === 'string' ? value : '');
  });

  ipcMain.handle('vault:yubikey-provision-cancel', async (): Promise<boolean> => {
    if (!activeYubiKeyProvisionSession) {
      return false;
    }
    activeYubiKeyProvisionSession.cancel();
    activeYubiKeyProvisionSession = null;
    return true;
  });

  ipcMain.handle(
    'vault:yubikey-provision-terminal-fallback',
    async (_, req?: YubiKeyProvisionStartRequest) => {
      return launchYubiKeyTerminalFallback({ name: req?.name });
    }
  );

  ipcMain.handle(
    'vault:test-unlock',
    async (_, vaultId: string): Promise<VaultTestUnlockResult> => {
      try {
        const backend = vaultRegistry.get(vaultId);
        const summaries = await backend.list();
        if (summaries.length === 0) {
          return { ok: true };
        }
        const first = summaries[0];
        // Decrypt one entry strictly inside main process to verify hardware PIN+Touch unlock;
        // never return secret plaintext to the renderer.
        await backend.get(first.id, { caller: 'migration-wizard-test', userInitiated: true });
        return { ok: true, testedPath: first.path || first.id };
      } catch (err) {
        return {
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }
  );

  ipcMain.handle('vault:policy-escalations', async (_, vaultId: string) => {
    const backend = vaultRegistry.get(vaultId);
    if (backend instanceof VoidNativeBackend) {
      return backend.getPendingPolicyEscalations();
    }
    return [];
  });

  ipcMain.handle('vault:approve-policy-escalation', async (_, vaultId: string, uuid: string) => {
    const backend = vaultRegistry.get(vaultId);
    if (!(backend instanceof VoidNativeBackend)) {
      throw new Error(`Policy escalations are only supported on void-native vaults.`);
    }
    await backend.approvePolicyEscalation(uuid);
  });

  ipcMain.handle('vault:reject-policy-escalation', async (_, vaultId: string, uuid: string) => {
    const backend = vaultRegistry.get(vaultId);
    if (!(backend instanceof VoidNativeBackend)) {
      throw new Error(`Policy escalations are only supported on void-native vaults.`);
    }
    await backend.rejectPolicyEscalation(uuid);
  });

  ipcMain.handle('gopass:version', async () => {
    return app.getVersion();
  });

  ipcMain.handle('app:get-release-notes', async (_, version?: string): Promise<ReleaseNotesInfo> => {
    const rawVersion = (version || app.getVersion() || '').trim();
    const targetVersion = rawVersion.replace(/^v/i, '');
    const tagName = `v${targetVersion}`;
    const releaseUrl = `https://github.com/duhruh/void/releases/tag/${tagName}`;
    const allReleasesUrl = 'https://github.com/duhruh/void/releases';

    const cached = releaseNotesCache.get(tagName);
    if (cached && cached.ok) {
      return cached;
    }

    const fetchRelease = async (apiUrl: string): Promise<Response> => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 8_000);
      try {
        return await net.fetch(apiUrl, {
          headers: {
            Accept: 'application/vnd.github+json',
            'User-Agent': `Void-Desktop/${targetVersion || 'dev'}`,
          },
          signal: controller.signal,
        });
      } finally {
        clearTimeout(timer);
      }
    };

    try {
      let res = await fetchRelease(`https://api.github.com/repos/duhruh/void/releases/tags/${encodeURIComponent(tagName)}`);
      if (res.status === 404) {
        res = await fetchRelease('https://api.github.com/repos/duhruh/void/releases/latest');
      }
      if (!res.ok) {
        return {
          ok: false,
          version: targetVersion,
          tagName,
          url: releaseUrl,
          allReleasesUrl,
          error: `GitHub returned HTTP ${res.status}.`,
        };
      }
      const data = (await res.json()) as {
        tag_name?: string;
        name?: string;
        body?: string;
        published_at?: string;
        html_url?: string;
      };
      const info: ReleaseNotesInfo = {
        ok: true,
        version: targetVersion,
        tagName: data.tag_name || tagName,
        title: data.name || data.tag_name || tagName,
        body: data.body || '',
        publishedAt: data.published_at,
        url: data.html_url || releaseUrl,
        allReleasesUrl,
      };
      releaseNotesCache.set(tagName, info);
      return info;
    } catch (err: any) {
      return {
        ok: false,
        version: targetVersion,
        tagName,
        url: releaseUrl,
        allReleasesUrl,
        error: err?.message || 'Unable to load release notes while offline.',
      };
    }
  });

  ipcMain.handle('gopass:update:check', async () => {
    const status = await voidUpdater.checkForUpdates(currentConfig);
    return {
      updateAvailable: status.phase === 'available' || status.phase === 'ready',
      version: status.targetVersion,
      status,
      error: status.error,
    };
  });

  ipcMain.handle('gopass:update:status', async () => {
    return voidUpdater.getStatus();
  });

  ipcMain.handle('gopass:update:download', async () => {
    return voidUpdater.downloadUpdate(currentConfig);
  });

  ipcMain.handle('gopass:update:apply', async () => {
    await voidUpdater.applyUpdateAndRestart(currentConfig, {
      beforeExit: prepareSplashForUpdateRestart,
    });
  });

  ipcMain.handle('gopass:update:install', async () => {
    const currentStatus = voidUpdater.getStatus();
    if (currentStatus.phase !== 'ready') {
      const downloaded = await voidUpdater.downloadUpdate(currentConfig);
      if (downloaded.phase !== 'ready') {
        throw new Error(downloaded.error || downloaded.message || 'Update download failed');
      }
    }
    await voidUpdater.applyUpdateAndRestart(currentConfig, {
      beforeExit: prepareSplashForUpdateRestart,
    });
  });

  ipcMain.handle('gopass:update:preview-splash', async () => {
    const useDevServer = await checkDevServer();
    createSplashWindow(useDevServer, true);
    try {
      await voidUpdater.runSplashPreview();
    } finally {
      closeSplashWindow();
    }
  });

  ipcMain.handle('gpg:list-keys', async () => {
    await refreshProcessPath();
    return openPgpCryptoProvider.listPublicKeys();
  });

  ipcMain.handle('gpg:check', async () => {
    await refreshProcessPath();
    return openPgpCryptoProvider.checkGpg();
  });

  ipcMain.handle('gpg:sign', async (_, payload: string) => {
    return openPgpSigningProvider.clearsign(payload);
  });

  ipcMain.handle('gpg:sign-detached', async (_, payloadBase64: string) => {
    return openPgpSigningProvider.signDetachedBase64(payloadBase64);
  });

  ipcMain.handle('gpg:encrypt', async (_, payloadBase64: string, recipientKeyId: string) => {
    return openPgpCryptoProvider.encryptBase64(payloadBase64, recipientKeyId);
  });

  ipcMain.handle('file-token:select', async (event) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return null;
    const result = await dialog.showOpenDialog(window, {
      properties: ['openFile'],
    });
    if (result.canceled || !result.filePaths?.[0]) return null;
    return fileTokenStore.registerFile(result.filePaths[0]);
  });

  ipcMain.handle('file-token:read-base64', async (_, token: string) => {
    return fileTokenStore.readBase64(token);
  });

  ipcMain.handle('file-token:release', async (_, token: string) => {
    fileTokenStore.release(token);
  });

  // Tamper-evident local audit log IPC handlers
  ipcMain.handle('audit:query', async (_, rawFilter?: AuditQueryFilter) => {
    const filter: AuditQueryFilter = {};
    if (rawFilter && typeof rawFilter === 'object' && !Array.isArray(rawFilter)) {
      if (typeof rawFilter.caller === 'string') filter.caller = rawFilter.caller;
      if (typeof rawFilter.targetHandle === 'string') filter.targetHandle = rawFilter.targetHandle;
      if (
        typeof rawFilter.eventType === 'string' &&
        VALID_AUDIT_EVENT_TYPES.has(rawFilter.eventType as AuditEventType)
      ) {
        filter.eventType = rawFilter.eventType as AuditEventType;
      }
      if (typeof rawFilter.decision === 'string') filter.decision = rawFilter.decision as AuditDecision;
      if (typeof rawFilter.fromTimestamp === 'string') filter.fromTimestamp = rawFilter.fromTimestamp;
      if (typeof rawFilter.toTimestamp === 'string') filter.toTimestamp = rawFilter.toTimestamp;
      if (typeof rawFilter.touchVerified === 'boolean') filter.touchVerified = rawFilter.touchVerified;
      if (typeof rawFilter.limit === 'number') filter.limit = rawFilter.limit;
      if (typeof rawFilter.offset === 'number') filter.offset = rawFilter.offset;
      if (typeof rawFilter.newestFirst === 'boolean') filter.newestFirst = rawFilter.newestFirst;
    }
    return getAuditLog().query(filter);
  });

  ipcMain.handle('audit:verify', async () => {
    return getAuditLog().verify();
  });

  ipcMain.handle('audit:export', async (event) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) {
      return { ok: false, error: 'Unable to open save dialog without an active window.' };
    }
    const dateStamp = new Date().toISOString().slice(0, 10);
    const saveResult = await dialog.showSaveDialog(window, {
      title: 'Export Audit Log',
      defaultPath: `void-audit-log-${dateStamp}.jsonl`,
      filters: [{ name: 'JSON Lines', extensions: ['jsonl', 'log'] }],
    });
    if (saveResult.canceled || !saveResult.filePath) {
      return { ok: false, canceled: true };
    }
    const exported = await getAuditLog().exportJsonl();
    await fsPromises.writeFile(saveResult.filePath, exported.jsonl, {
      encoding: 'utf8',
      mode: 0o600,
    });
    return {
      ok: true,
      filePath: saveResult.filePath,
      entryCount: exported.entryCount,
      verification: exported.verification,
      exportedAt: exported.exportedAt,
    };
  });

  ipcMain.handle('audit:rotate', async () => {
    return getAuditLog().rotate();
  });

  ipcMain.handle('audit:stats', async () => {
    return getAuditLog().getStats();
  });

  // Secret broker policy & in-memory lease management IPC handlers
  ipcMain.handle('broker:get-policy', async (_, handle: string) => {
    const parsed = parseOpaqueHandle(handle);
    const store = getBrokerPolicyStore();
    if (vaultRegistry.has(parsed.vaultId)) {
      const backend = vaultRegistry.get(parsed.vaultId);
      if (backend.supportsEncryptedIndex && backend instanceof VoidNativeBackend) {
        const trustedPolicies = await loadTrustedPoliciesForVault(parsed.vaultId);
        const trustedPolicy = trustedPolicies[parsed.entryId];
        // Read policy strictly from the cached RAM index so selecting a secret never
        // triggers a second hardware YubiKey decrypt/touch.
        const entryPolicy = backend.getCachedEntryPolicy(parsed.entryId);
        const resolved = await store.resolvePolicy({
          handle: parsed.canonical,
          supportsEncryptedIndex: true,
          entryPolicy,
          trustedPolicy,
        });
        return resolved.policy;
      }
    }
    return store.getPolicy(parsed.canonical);
  });

  ipcMain.handle(
    'broker:set-policy',
    async (_, handle: string, policy: Partial<BrokerPolicy | CanonicalBrokerPolicy>) => {
      const parsed = parseOpaqueHandle(handle);
      const saved = await getBrokerPolicyStore().setPolicy(parsed.canonical, policy);
      if (vaultRegistry.has(parsed.vaultId)) {
        const backend = vaultRegistry.get(parsed.vaultId);
        if (backend.supportsEncryptedIndex && backend instanceof VoidNativeBackend) {
          const trustedPolicies = await loadTrustedPoliciesForVault(parsed.vaultId);
          trustedPolicies[parsed.entryId] = {
            brokerable: saved.brokerable,
            allow_raw_read: saved.allow_raw_read,
            allowed_hosts: [...saved.allowed_hosts],
            inject_mode: saved.inject_mode,
            ...(saved.header_template !== undefined ? { header_template: saved.header_template } : {}),
            ...(saved.query_param !== undefined ? { query_param: saved.query_param } : {}),
            require_touch: saved.require_touch,
            max_lease_seconds: saved.max_lease_seconds,
          };
          await saveTrustedPoliciesForVault(parsed.vaultId, trustedPolicies);
        }
      }
      // Fail-closed: revoke active leases for this handle whenever its policy changes
      leaseManager.revokeForHandle(parsed.canonical);
      return saved;
    }
  );

  ipcMain.handle('broker:delete-policy', async (_, handle: string) => {
    const parsed = parseOpaqueHandle(handle);
    const removed = await getBrokerPolicyStore().deletePolicy(parsed.canonical);
    leaseManager.revokeForHandle(parsed.canonical);
    return removed;
  });

  ipcMain.handle('broker:list-brokerable', async () => {
    return listBrokerableEntriesForMain();
  });

  ipcMain.handle('broker:list-leases', async () => {
    return leaseManager.listActive();
  });

  ipcMain.handle('broker:revoke-lease', async (_, leaseId: string) => {
    assertNonEmptyString(leaseId, 'leaseId');
    return leaseManager.revoke(leaseId);
  });

  ipcMain.handle('broker:revoke-all-leases', async () => {
    return leaseManager.purgeAll();
  });

  ipcMain.handle('broker:http-request', async (_, request: BrokerHttpRequestInput) => {
    const caller: CallerAttribution = {
      pid: process.pid,
      processName: 'void-renderer',
      verified: true,
      transport: 'internal',
    };
    return executeBrokeredHttpRequest(request, caller, createBrokerHttpProxyDeps());
  });

  ipcMain.handle('ai:status', async () => {
    return aiOrchestrator.getStatusSnapshot();
  });

  ipcMain.handle('ai:get-security-briefing', async (_, options?: { windowHours?: number }) => {
    return briefingService.getBriefing(options);
  });

  ipcMain.handle('ai:list-providers', async () => {
    return aiOrchestrator.listProviders();
  });

  ipcMain.handle('ai:get-config', async () => {
    return aiOrchestrator.getConfig();
  });

  ipcMain.handle('ai:update-config', async (_, rawConfig: Partial<AiConfig>) => {
    const sanitized = sanitizeAiConfig(rawConfig);
    currentConfig = { ...currentConfig, ai: sanitized };
    saveConfig(currentConfig);
    return aiOrchestrator.updateConfig(sanitized);
  });

  ipcMain.handle('ai:confirm-cloud-capability', async (_, capability: AiCapability) => {
    assertNonEmptyString(capability, 'capability');
    const updated = aiOrchestrator.confirmCloudCapability(capability);
    currentConfig = { ...currentConfig, ai: updated };
    saveConfig(currentConfig);
    return updated;
  });

  ipcMain.handle('ai:revoke-cloud-capability', async (_, capability: AiCapability) => {
    assertNonEmptyString(capability, 'capability');
    const updated = aiOrchestrator.revokeCloudCapability(capability);
    currentConfig = { ...currentConfig, ai: updated };
    saveConfig(currentConfig);
    return updated;
  });

  ipcMain.handle('ai:local-detect', async () => {
    return detectLocalRuntimes();
  });

  ipcMain.handle('ai:cloud-set-key', async (_, providerId: string, apiKey: string) => {
    assertNonEmptyString(providerId, 'providerId');
    assertNonEmptyString(apiKey, 'apiKey');
    getCloudKeyStore().setKey(providerId, apiKey);
    return { configured: true };
  });

  ipcMain.handle('ai:cloud-has-key', async (_, providerId: string) => {
    assertNonEmptyString(providerId, 'providerId');
    return getCloudKeyStore().hasKey(providerId);
  });

  ipcMain.handle('ai:cloud-clear-key', async (_, providerId: string) => {
    assertNonEmptyString(providerId, 'providerId');
    return getCloudKeyStore().clearKey(providerId);
  });

  ipcMain.handle('ai:embed', async (_, texts: string[], ctx: AiRequestContext) => {
    return aiOrchestrator.embed(texts, ctx);
  });

  ipcMain.handle(
    'ai:complete-structured',
    async (_, systemPrompt: string, userPayload: string, schemaId: string, ctx: AiRequestContext) => {
      return aiOrchestrator.completeStructured(systemPrompt, userPayload, schemaId, ctx);
    }
  );

  ipcMain.handle(
    'ai:stream-start',
    async (event, systemPrompt: string, userPayload: string, ctx: AiRequestContext) => {
      const { streamId, controller } = aiOrchestrator.createManagedStream();
      const sender = event.sender;
      const sendEvent = (payload: AiStreamEvent) => {
        if (sender && !sender.isDestroyed()) {
          sender.send('ai:stream-event', payload);
        }
      };

      void (async () => {
        try {
          for await (const chunk of aiOrchestrator.streamText(systemPrompt, userPayload, {
            ...ctx,
            signal: controller.signal,
          })) {
            sendEvent({ streamId, type: 'chunk', chunk });
          }
          sendEvent({ streamId, type: 'done' });
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          const code = err instanceof AiSecurityError ? err.code : undefined;
          sendEvent({ streamId, type: 'error', error: message, ...(code ? { code } : {}) });
        } finally {
          aiOrchestrator.releaseManagedStream(streamId);
        }
      })();

      return { streamId };
    }
  );

  ipcMain.handle('ai:stream-cancel', async (_, streamId: string) => {
    assertNonEmptyString(streamId, 'streamId');
    return aiOrchestrator.cancelStream(streamId);
  });

  ipcMain.handle('ai:micro-status', async (_, modelId?: string) => {
    const entry = resolveMicroManifestEntry(modelId);
    return getMicroModelDownloader().getStatus(entry.id, entry);
  });

  ipcMain.handle('ai:micro-download', async (event, modelId?: string) => {
    const entry = resolveMicroManifestEntry(modelId);
    const existing = activeMicroDownloads.get(entry.id);
    if (existing) {
      throw new AiSecurityError('INVALID_PAYLOAD', `Download already in progress for "${entry.id}".`);
    }
    const controller = new AbortController();
    activeMicroDownloads.set(entry.id, controller);
    const sender = event.sender;
    const sendProgress = (payload: MicroModelProgressEvent) => {
      if (sender && !sender.isDestroyed()) {
        sender.send('ai:micro-progress', payload);
      }
    };
    try {
      const status = await getMicroModelDownloader().downloadModel(entry, {
        signal: controller.signal,
        onProgress: sendProgress,
      });
      if (status.state === 'installed' && status.verifiedSha256) {
        const nextAi = sanitizeAiConfig({
          ...aiOrchestrator.getConfig(),
          embeddedMicro: {
            enabled: Boolean(aiOrchestrator.getConfig().embeddedMicro?.enabled),
            modelId: entry.id,
            verifiedSha256: status.verifiedSha256,
          },
        });
        currentConfig = { ...currentConfig, ai: nextAi };
        saveConfig(currentConfig);
        aiOrchestrator.updateConfig(nextAi);
      }
      return status;
    } finally {
      activeMicroDownloads.delete(entry.id);
    }
  });

  ipcMain.handle('ai:micro-cancel-download', async (_, modelId?: string) => {
    const entry = resolveMicroManifestEntry(modelId);
    const controller = activeMicroDownloads.get(entry.id);
    if (!controller) return false;
    controller.abort();
    activeMicroDownloads.delete(entry.id);
    return true;
  });

  ipcMain.handle('ai:micro-import-local', async (event, localPath?: string, modelId?: string) => {
    const entry = resolveMicroManifestEntry(modelId);
    let targetPath = typeof localPath === 'string' && localPath.trim() ? localPath.trim() : '';
    if (!targetPath) {
      const win = BrowserWindow.fromWebContents(event.sender) ?? undefined;
      const result = win
        ? await dialog.showOpenDialog(win, {
            title: 'Import Verified Micro-AI Bundle',
            properties: ['openFile'],
            filters: [
              { name: 'ONNX Micro-AI Bundle', extensions: ['onnx', 'bin', 'tar', 'gz'] },
              { name: 'All Files', extensions: ['*'] },
            ],
          })
        : await dialog.showOpenDialog({
            title: 'Import Verified Micro-AI Bundle',
            properties: ['openFile'],
            filters: [
              { name: 'ONNX Micro-AI Bundle', extensions: ['onnx', 'bin', 'tar', 'gz'] },
              { name: 'All Files', extensions: ['*'] },
            ],
          });
      if (result.canceled || !result.filePaths?.[0]) {
        return getMicroModelDownloader().getStatus(entry.id, entry);
      }
      targetPath = result.filePaths[0];
    }
    const sender = event.sender;
    const status = await getMicroModelDownloader().importLocalBundle(targetPath, entry, {
      onProgress: (payload) => {
        if (sender && !sender.isDestroyed()) {
          sender.send('ai:micro-progress', payload);
        }
      },
    });
    if (status.state === 'installed' && status.verifiedSha256) {
      const nextAi = sanitizeAiConfig({
        ...aiOrchestrator.getConfig(),
        embeddedMicro: {
          enabled: Boolean(aiOrchestrator.getConfig().embeddedMicro?.enabled),
          modelId: entry.id,
          verifiedSha256: status.verifiedSha256,
        },
      });
      currentConfig = { ...currentConfig, ai: nextAi };
      saveConfig(currentConfig);
      aiOrchestrator.updateConfig(nextAi);
    }
    return status;
  });

  ipcMain.handle('ai:micro-remove', async (_, modelId?: string) => {
    const entry = resolveMicroManifestEntry(modelId);
    const controller = activeMicroDownloads.get(entry.id);
    if (controller) {
      controller.abort();
      activeMicroDownloads.delete(entry.id);
    }
    const removed = await getMicroModelDownloader().removeModel(entry.id, entry);
    const prevAi = aiOrchestrator.getConfig();
    if (!prevAi.embeddedMicro?.modelId || prevAi.embeddedMicro.modelId === entry.id) {
      const nextAi = sanitizeAiConfig({
        ...prevAi,
        tier1Provider: prevAi.tier1Provider === 'embedded-micro' ? 'disabled' : prevAi.tier1Provider,
        embeddedMicro: { enabled: false },
      });
      currentConfig = { ...currentConfig, ai: nextAi };
      saveConfig(currentConfig);
      aiOrchestrator.updateConfig(nextAi);
    }
    const status = await getMicroModelDownloader().getStatus(entry.id, entry);
    return { removed, status };
  });

  ipcMain.handle('ai:index-status', async (_, vaultId?: string): Promise<SemanticIndexStatus> => {
    if (vaultId !== undefined) {
      assertNonEmptyString(vaultId, 'vaultId');
    }
    return semanticIndexManager.getStatus(vaultId);
  });

  ipcMain.handle(
    'ai:index-search',
    async (
      _,
      query: string,
      options?: { vaultId?: string; topK?: number }
    ): Promise<SemanticIndexSearchResult[]> => {
      assertNonEmptyString(query, 'query');
      const topK =
        options?.topK !== undefined && Number.isFinite(options.topK) && options.topK > 0
          ? Math.min(Math.floor(options.topK), 100)
          : 10;
      const targetVaultId = options?.vaultId ?? vaultRegistry.getDefault()?.id;
      if (!targetVaultId) {
        return [];
      }
      const status = semanticIndexManager.getStatus(targetVaultId);
      if (!status.loadedVaultIds.includes(targetVaultId)) {
        await semanticIndexManager.load(targetVaultId);
      }
      const [queryVector] = await aiOrchestrator.embed([query], {
        tier: 1,
        capability: 'embed',
        allowCloud: false,
      });
      if (!queryVector) {
        return [];
      }
      return semanticIndexManager.search(queryVector, topK);
    }
  );

  ipcMain.handle(
    'ai:parse-intent-command',
    async (_, query: string): Promise<ParsedIntentCommand | null> => {
      if (typeof query !== 'string') {
        return null;
      }
      return parseIntentCommand(query);
    }
  );

  ipcMain.handle(
    'ai:index-rebuild',
    async (_, vaultId?: string): Promise<SemanticIndexStatus> => {
      const targetVaultId = vaultId ?? vaultRegistry.getDefault()?.id;
      if (!targetVaultId) {
        throw new Error('No vault is available to rebuild semantic index.');
      }
      const summaries = await vaultRegistry.listEntries(targetVaultId);
      const entries: NonSecretIndexEntry[] = summaries.map((summary) => ({
        id: summary.id,
        path: summary.path,
        type: summary.type,
        tags: summary.tags,
      }));
      await semanticIndexManager.rebuildForVault(targetVaultId, entries, (texts) =>
        aiOrchestrator.embed(texts, {
          tier: 1,
          capability: 'embed',
          allowCloud: false,
        })
      );
      return semanticIndexManager.getStatus(targetVaultId);
    }
  );

  ipcMain.handle(
    'ai:doc-qa-open-session',
    async (_, vaultId: string, entryIds: string[]) => {
      assertNonEmptyString(vaultId, 'vaultId');
      return docQaService.openSession(vaultId, entryIds);
    }
  );

  ipcMain.handle(
    'ai:doc-qa-set-entries',
    async (_, sessionId: string, entryIds: string[]) => {
      assertNonEmptyString(sessionId, 'sessionId');
      return docQaService.setEntries(sessionId, entryIds);
    }
  );

  ipcMain.handle(
    'ai:doc-qa-ask-stream',
    async (event, sessionId: string, question: string) => {
      assertNonEmptyString(sessionId, 'sessionId');
      assertNonEmptyString(question, 'question');
      const { streamId, controller } = aiOrchestrator.createManagedStream();
      const sender = event.sender;
      const sendEvent = (payload: AiStreamEvent) => {
        if (sender && !sender.isDestroyed()) {
          sender.send('ai:stream-event', payload);
        }
      };

      void (async () => {
        try {
          for await (const chunk of docQaService.askStream(sessionId, question, {
            signal: controller.signal,
          })) {
            sendEvent({ streamId, type: 'chunk', chunk });
          }
          sendEvent({ streamId, type: 'done' });
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          const code = err instanceof AiSecurityError ? err.code : undefined;
          sendEvent({ streamId, type: 'error', error: message, ...(code ? { code } : {}) });
        } finally {
          aiOrchestrator.releaseManagedStream(streamId);
        }
      })();

      return { streamId };
    }
  );

  ipcMain.handle('ai:doc-qa-cancel-stream', async (_, streamId: string) => {
    assertNonEmptyString(streamId, 'streamId');
    return aiOrchestrator.cancelStream(streamId);
  });

  ipcMain.handle('ai:doc-qa-close-session', async (_, sessionId: string) => {
    assertNonEmptyString(sessionId, 'sessionId');
    return docQaService.closeSession(sessionId);
  });

  ipcMain.handle(
    'ai:taxonomy-analyze',
    async (_, vaultId?: string, options?: TaxonomyAnalyzeOptions): Promise<TaxonomyPlan> => {
      if (vaultId !== undefined) {
        assertNonEmptyString(vaultId, 'vaultId');
      }
      const targetVaultId = vaultId ?? vaultRegistry.getDefault()?.id;
      if (!targetVaultId) {
        throw new Error('No vault is available to analyze.');
      }
      return taxonomyService.analyze(targetVaultId, options);
    }
  );

  ipcMain.handle(
    'ai:taxonomy-apply',
    async (_, vaultId: string, operations: TaxonomyOperation[]): Promise<RefactorReceipt> => {
      assertNonEmptyString(vaultId, 'vaultId');
      if (!Array.isArray(operations)) {
        throw new Error('operations must be an array.');
      }
      return taxonomyService.applyRefactor(vaultId, operations);
    }
  );

  ipcMain.handle(
    'ai:taxonomy-rollback',
    async (_, vaultId: string, refactorId: string): Promise<RollbackRefactorResult> => {
      assertNonEmptyString(vaultId, 'vaultId');
      assertNonEmptyString(refactorId, 'refactorId');
      return taxonomyService.rollbackRefactor(vaultId, refactorId);
    }
  );

  ipcMain.handle(
    'ai:taxonomy-last-refactor',
    async (_, vaultId?: string): Promise<RefactorReceipt | null> => {
      if (vaultId !== undefined) {
        assertNonEmptyString(vaultId, 'vaultId');
      }
      const targetVaultId = vaultId ?? vaultRegistry.getDefault()?.id;
      if (!targetVaultId) {
        return null;
      }
      return taxonomyService.getLastRefactor(targetVaultId);
    }
  );

  ipcMain.handle(
    'ai:ingest-parse',
    async (
      _,
      rawText: string,
      existingPaths?: string[],
      vaultId?: string
    ): Promise<IngestParseResult> => {
      assertNonEmptyString(rawText, 'rawText');
      assertOptionalString(vaultId, 'vaultId');
      const targetVaultId = vaultId ?? vaultRegistry.getDefault()?.id;
      let resolvedPaths: string[] = Array.isArray(existingPaths)
        ? existingPaths.filter((p): p is string => typeof p === 'string')
        : [];
      if (resolvedPaths.length === 0 && targetVaultId) {
        try {
          const summaries = await vaultRegistry.listEntries(targetVaultId);
          resolvedPaths = summaries.map((s) => s.path || s.id);
        } catch {
          resolvedPaths = [];
        }
      }
      return ingestionService.parse(rawText, resolvedPaths, targetVaultId);
    }
  );

  ipcMain.handle(
    'ai:ingest-approve',
    async (
      event,
      sessionId: string,
      editedDraft: IngestedEntryDraft,
      vaultId?: string
    ): Promise<IngestApproveResult> => {
      assertNonEmptyString(sessionId, 'sessionId');
      assertOptionalString(vaultId, 'vaultId');
      const ctx = buildRendererAccessContext(event);
      return ingestionService.approve(sessionId, editedDraft, async (entry, sessionVaultId) => {
        const targetVaultId = vaultId ?? sessionVaultId ?? vaultRegistry.getDefault()?.id;
        if (!targetVaultId) {
          throw new Error('No active vault is available to save the ingested entry.');
        }
        await vaultRegistry.putEntry(targetVaultId, entry, ctx);

        if (dashboardWindow && !dashboardWindow.isDestroyed()) {
          dashboardWindow.webContents.send('gopass:secrets-changed', entry.path);
        }
        if (quickAccessWindow && !quickAccessWindow.isDestroyed()) {
          quickAccessWindow.webContents.send('gopass:secrets-changed', entry.path);
        }

        // Best-effort encrypted semantic index update (strictly non-secret metadata only)
        try {
          const nonSecretText = buildNonSecretEmbeddingText(entry);
          if (nonSecretText) {
            const [vector] = await aiOrchestrator.embed([nonSecretText], {
              tier: 1,
              capability: 'embed',
              allowCloud: false,
            });
            if (vector && vector.length > 0) {
              const status = semanticIndexManager.getStatus(targetVaultId);
              if (!status.loadedVaultIds.includes(targetVaultId)) {
                await semanticIndexManager.load(targetVaultId);
              }
              await semanticIndexManager.upsert(entry.id, nonSecretText, vector);
              await semanticIndexManager.persistEncrypted();
            }
          }
        } catch (err) {
          console.warn('Semantic index update skipped after ingestion:', err);
        }

        // Trigger VCS sync when configured on vault or globally
        const vc = resolveVaultConfigForIndex(targetVaultId);
        if (vc?.autoSyncOnWrite || currentConfig.gopass_core.auto_sync_on_write) {
          vaultRegistry
            .sync(targetVaultId)
            .catch((err) => console.error('Vault sync failed after ingestion:', err));
        }
      });
    }
  );

  ipcMain.handle('ai:ingest-cancel', async (_, sessionId: string): Promise<boolean> => {
    if (typeof sessionId !== 'string' || !sessionId.trim()) {
      return false;
    }
    return ingestionService.cancel(sessionId);
  });

  ipcMain.handle(
    'ai:draft-broker-policy',
    async (_, input: DraftBrokerPolicyInput): Promise<DraftBrokerPolicyResult> => {
      if (!input || typeof input !== 'object' || Array.isArray(input)) {
        throw new Error('Policy Copilot input must be an object.');
      }
      const sanitizedInput: DraftBrokerPolicyInput = {
        ...(typeof input.handle === 'string' ? { handle: input.handle.slice(0, 512) } : {}),
        ...(typeof input.tokenPrefix === 'string'
          ? { tokenPrefix: input.tokenPrefix.slice(0, 512) }
          : {}),
        ...(typeof input.docsSnippet === 'string'
          ? { docsSnippet: input.docsSnippet.slice(0, 32_768) }
          : {}),
        ...(typeof input.useAi === 'boolean' ? { useAi: input.useAi } : {}),
        ...(typeof input.allowCloud === 'boolean' ? { allowCloud: input.allowCloud } : {}),
      };
      // Never auto-persists policies; returns a validated draft for explicit human review.
      return policyCopilotService.draft(sanitizedInput);
    }
  );

  ipcMain.handle('firewall:status', async () => {
    return pasteGuard.getStatus();
  });

  ipcMain.handle('firewall:get-intercept', async () => {
    return getFirewallInterceptController().getActiveIntercept();
  });

  ipcMain.handle('firewall:resolve-intercept', async (_, sessionId: string, action: FirewallInterceptAction) => {
    if (typeof sessionId !== 'string' || !sessionId.trim()) {
      return {
        ok: false,
        sessionId: String(sessionId ?? ''),
        action,
        decision: 'cancelled',
        error: 'Invalid intercept sessionId.',
      };
    }
    if (!VALID_FIREWALL_INTERCEPT_ACTIONS.has(action)) {
      return {
        ok: false,
        sessionId,
        action,
        decision: 'cancelled',
        error: 'Unsupported intercept action.',
      };
    }
    const result = await getFirewallInterceptController().resolveIntercept(sessionId, action);
    if (result.ok && firewallInterceptWindow && !firewallInterceptWindow.isDestroyed()) {
      if (!getFirewallInterceptController().getActiveIntercept()) {
        firewallInterceptWindow.hide();
      }
    }
    return result;
  });

  ipcMain.handle('firewall:allowlist-list', async () => {
    return getFirewallAllowlistStore().list();
  });

  ipcMain.handle('firewall:allowlist-remove', async (_, ruleId: string) => {
    if (typeof ruleId !== 'string' || !ruleId.trim()) return false;
    return getFirewallAllowlistStore().remove(ruleId);
  });

  ipcMain.handle('firewall:allowlist-clear', async () => {
    return getFirewallAllowlistStore().clear();
  });

  ipcMain.handle('firewall:destination-status', async () => {
    return targetInspector.getPermissionStatus();
  });

  ipcMain.handle('firewall:context', async () => {
    return contextAwareness.getSnapshot();
  });

  ipcMain.handle('firewall:report-origin', async (_, report: BrowserOriginReport) => {
    const origin = originBridge.reportOrigin(report);
    return { accepted: origin !== null, origin };
  });

  // Guided Security Workflows (RFC 0002 M10 / #97)
  const listEntriesForWorkflows = async (
    vaultId?: string,
    options?: { includeSecret?: boolean }
  ): Promise<
    Array<{
      id: string;
      path: string;
      vaultId: string;
      type: VaultEntry['type'];
      tags: string[];
      brokerable: boolean;
      updatedAt: number;
      metadata: Record<string, string>;
      secret?: string;
      classicalOnlyHistory: boolean;
    }>
  > => {
    const allVaults = vaultRegistry.listVaults();
    const targetVaults = vaultId ? allVaults.filter((v) => v.id === vaultId) : allVaults;
    const results: Array<{
      id: string;
      path: string;
      vaultId: string;
      type: VaultEntry['type'];
      tags: string[];
      brokerable: boolean;
      updatedAt: number;
      metadata: Record<string, string>;
      secret?: string;
      classicalOnlyHistory: boolean;
    }> = [];

    for (const v of targetVaults) {
      let backend;
      try {
        backend = vaultRegistry.get(v.id);
      } catch {
        continue;
      }
      const classicalOnlyHistory = !backend.supportsNativePQ;
      let summaries;
      try {
        summaries = await backend.list();
      } catch {
        continue;
      }
      const shouldDecrypt = backend.kind !== 'gopass';
      let consecutiveFailures = 0;
      let abortDecrypt = false;
      for (const summary of summaries) {
        if (!shouldDecrypt || abortDecrypt) {
          results.push({
            id: summary.id,
            path: summary.path,
            vaultId: v.id,
            type: summary.type,
            tags: summary.tags ?? [],
            brokerable: Boolean(summary.brokerable),
            updatedAt: summary.updatedAt,
            metadata: {},
            classicalOnlyHistory,
          });
          continue;
        }
        try {
          const entry = await backend.get(summary.id, {
            caller: 'void-security-workflows',
            purpose: options?.includeSecret ? 'in-ram-reuse-check' : 'metadata-workflow-scan',
            userInitiated: true,
          });
          consecutiveFailures = 0;
          results.push({
            id: entry.id,
            path: entry.path,
            vaultId: v.id,
            type: entry.type,
            tags: entry.tags ?? [],
            brokerable: Boolean(entry.brokerable),
            updatedAt: entry.updatedAt,
            metadata: entry.metadata ?? {},
            ...(options?.includeSecret ? { secret: entry.secret } : {}),
            classicalOnlyHistory,
          });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          consecutiveFailures += 1;
          // Stop decrypting immediately if the user cancels PIN/touch or failures repeat.
          if (/cancel|abort|83886179|operation cancelled/i.test(msg) || consecutiveFailures >= 2) {
            abortDecrypt = true;
          }
          results.push({
            id: summary.id,
            path: summary.path,
            vaultId: v.id,
            type: summary.type,
            tags: summary.tags ?? [],
            brokerable: Boolean(summary.brokerable),
            updatedAt: summary.updatedAt,
            metadata: {},
            classicalOnlyHistory,
          });
        }
      }
    }
    return results;
  };

  ipcMain.handle('integrations:get-status', async (): Promise<IntegrationsStatusSnapshot> => {
    const paths = resolveIntegrationPaths({
      isPackaged: app.isPackaged,
      resourcesPath: process.resourcesPath,
      appPath: app.getAppPath(),
      execPath: process.execPath,
    });
    const mcpSnippets = buildMcpSnippets(paths);
    const brokerable = await listBrokerableEntriesForMain().catch(() => []);
    const currentSnap = originBridge.getCurrentOrigin();
    const userDataDir = app.getPath('userData');
    const cli = checkVoidCliInPath();
    return {
      paths,
      mcpSnippets,
      voidRunExample: cli.installed
        ? 'void run -- docker compose up'
        : `"${paths.cliLauncherPath}" run -- docker compose up`,
      cli,
      brokerableCount: brokerable.length,
      activeLeaseCount: leaseManager.listActive().length,
      extensionConnected: originBridge.hasFreshOrigin(),
      ...(currentSnap?.origin ? { currentOrigin: currentSnap.origin } : {}),
      originBridgeHost: checkOriginBridgeHostRegistered(userDataDir),
    };
  });

  ipcMain.handle(
    'integrations:install-cli',
    async (): Promise<{
      ok: boolean;
      status: VoidCliInstallStatus;
      message: string;
      error?: string;
    }> => {
      const paths = resolveIntegrationPaths({
        isPackaged: app.isPackaged,
        resourcesPath: process.resourcesPath,
        appPath: app.getAppPath(),
        execPath: process.execPath,
      });
      return installVoidCliToPath({ paths });
    }
  );

  ipcMain.handle(
    'integrations:register-origin-host',
    async (
      _,
      extensionId?: string
    ): Promise<{ ok: boolean; status?: OriginBridgeRegistrationStatus; error?: string }> => {
      const paths = resolveIntegrationPaths({
        isPackaged: app.isPackaged,
        resourcesPath: process.resourcesPath,
        appPath: app.getAppPath(),
        execPath: process.execPath,
      });
      return registerOriginBridgeNativeHost({
        extensionId,
        originHostPath: paths.originHostLauncherPath,
        userDataDir: app.getPath('userData'),
      });
    }
  );

  ipcMain.handle(
    'integrations:open-extension-folder',
    async (): Promise<{ ok: boolean; path: string; error?: string }> => {
      const paths = resolveIntegrationPaths({
        isPackaged: app.isPackaged,
        resourcesPath: process.resourcesPath,
        appPath: app.getAppPath(),
        execPath: process.execPath,
      });
      const errMsg = await shell.openPath(paths.extensionDirPath);
      return {
        ok: !errMsg,
        path: paths.extensionDirPath,
        ...(errMsg ? { error: errMsg } : {}),
      };
    }
  );

  ipcMain.handle(
    'integrations:test-gatekeeper',
    async (): Promise<{ ok: boolean; decision: string; leaseGranted: boolean }> => {
      const caller: CallerAttribution = {
        pid: process.pid,
        processName: 'Void Walkthrough (Demo)',
        verified: true,
        transport: 'internal',
      };
      const res = await showGatekeeperPrompt({
        id: generateGatekeeperPromptId('demo'),
        mode: 'agent-consent',
        caller,
        intentSummary: {
          summary: 'Interactive walkthrough test — no real secret will be accessed.',
          riskLevel: 'low',
          signals: ['read_only'],
        },
        payload: {
          targetHandle: 'void://demo/stripe-sandbox',
          allowedHosts: ['api.stripe.com'],
          injectMode: 'http_header',
          requestedTtlSeconds: 60,
          requireTouch: false,
          reason: 'Interactive walkthrough test — no real secret will be accessed.',
        },
      });
      const approved = Boolean(
        res.ok ||
          res.decision === 'approved' ||
          res.decision === 'approved_once' ||
          res.decision === 'approved_ttl'
      );
      if (approved) {
        leaseManager.grant({
          callerFingerprint: buildCallerFingerprint(caller),
          callerName: 'Void Walkthrough (Demo)',
          callerPid: process.pid,
          handle: 'void://demo/stripe-sandbox',
          scope: 'api.stripe.com',
          injectMode: 'http_header',
          ttlSeconds: res.leaseTtlSeconds && res.leaseTtlSeconds > 0 ? res.leaseTtlSeconds : 60,
          touchVerified: Boolean(res.touchVerified),
        });
      }
      return {
        ok: approved,
        decision: res.decision || (approved ? 'approved' : 'denied'),
        leaseGranted: approved,
      };
    }
  );

  ipcMain.handle(
    'workflows:email-migration',
    async (_, req: EmailMigrationIpcRequest) => {
      if (!req || typeof req.target !== 'string') {
        throw new Error('target email or domain is required.');
      }
      const entries = await listEntriesForWorkflows(req.vaultId, { includeSecret: false });
      const safeEntries: Array<EmailMigrationEntryInput & Record<string, unknown>> = entries.map(
        (e) => ({
          id: e.id,
          path: e.path,
          vaultId: e.vaultId,
          type: e.type,
          tags: e.tags,
          brokerable: e.brokerable,
          updatedAt: e.updatedAt,
          metadata: e.metadata,
        })
      );
      return buildEmailMigrationPlan(safeEntries, {
        target: req.target,
        newEmail: req.newEmail,
      });
    }
  );

  ipcMain.handle(
    'workflows:rotation-coach',
    async (_, req?: RotationCoachIpcRequest) => {
      const rawEntries = await listEntriesForWorkflows(req?.vaultId, { includeSecret: true });
      const coachEntries: RotationCoachEntryInput[] = rawEntries.map((e) => {
        const hostnames: string[] = [];
        for (const [k, v] of Object.entries(e.metadata)) {
          if (/(url|uri|host|domain|site)/i.test(k) && typeof v === 'string' && v.trim()) {
            try {
              const parsed = new URL(/^https?:\/\//i.test(v) ? v : `https://${v}`);
              if (parsed.hostname) hostnames.push(parsed.hostname.toLowerCase());
            } catch {
              // Ignore unparseable host values.
            }
          }
        }
        return {
          id: e.id,
          path: e.path,
          vaultId: e.vaultId,
          type: e.type,
          tags: e.tags,
          brokerable: e.brokerable,
          updatedAt: e.updatedAt,
          hostnames,
          secret: e.secret,
          classicalOnlyHistory: e.classicalOnlyHistory,
        };
      });
      return buildRotationCoachPlan(coachEntries, {
        aiOrchestrator,
        useAi: Boolean(req?.useAi),
        allowCloud: Boolean(req?.allowCloud),
      });
    }
  );

  ipcMain.handle(
    'workflows:constraint-pwgen',
    async (_, req: ConstraintPwgenRequest) => {
      if (!req || typeof req.prompt !== 'string') {
        return {
          ok: false,
          code: 'EMPTY_PROMPT',
          error: 'Enter a password constraint.',
        };
      }
      return generateConstraintPassword(req.prompt, {
        aiOrchestrator,
        useAi: Boolean(req.useAi),
        allowCloud: Boolean(req.allowCloud),
      });
    }
  );

  ipcMain.handle(
    'workflows:crypto-advisor',
    async (_, req: CryptoAdvisorRequest) => {
      if (!req || typeof req.question !== 'string' || !req.question.trim()) {
        throw new Error('question is required.');
      }
      const postureReport = await runCurrentSecurityPostureAudit().catch(() => null);

      const defaultVaultId = req.vaultId ?? vaultRegistry.getDefault()?.id;
      const defaultVaultCfg = defaultVaultId ? resolveVaultConfigForIndex(defaultVaultId) : undefined;
      let vcsStatus = null;
      if (defaultVaultCfg?.path) {
        try {
          const adapter = await detectVcsAdapter(defaultVaultCfg.path);
          if (adapter) {
            vcsStatus = await adapter.status(defaultVaultCfg.path);
          }
        } catch {
          vcsStatus = null;
        }
      }

      let cryptoHealth = null;
      if (defaultVaultId) {
        try {
          const backend = vaultRegistry.get(defaultVaultId);
          cryptoHealth = {
            provider: backend.supportsNativePQ ? ('age' as const) : ('openpgp' as const),
            available: true,
            supportsPQ: Boolean(backend.supportsNativePQ),
            checks: [],
          };
        } catch {
          cryptoHealth = null;
        }
      } else if (postureReport) {
        cryptoHealth = {
          provider: postureReport.algorithms.hasPostQuantum ? ('age' as const) : ('openpgp' as const),
          available: postureReport.algorithms.available,
          supportsPQ: Boolean(postureReport.algorithms.hasPostQuantum && !postureReport.algorithms.hasClassicalOnly),
          checks: [],
        };
      }

      return askCryptoAdvisor(
        {
          question: req.question,
          cryptoHealth,
          vcsStatus,
          postureReport,
        },
        {
          aiOrchestrator,
          useAi: Boolean(req.useAi),
          allowCloud: Boolean(req.allowCloud),
        }
      );
    }
  );

  ipcMain.handle(
    'workflows:incident-panic',
    async (_, req?: IncidentPanicRequest) => {
      return runIncidentPanic(
        {
          listActiveLeases: () => leaseManager.listActive(),
          purgeAllLeases: () => leaseManager.purgeAll(),
          purgeClipboard: () => {
            const cleared = clipboardSecurity.purgeIfOwned();
            try {
              clipboard.clear();
            } catch {
              return cleared;
            }
            return true;
          },
          purgeInMemoryCaches: () => {
            handleSecurityLockOrSuspend();
          },
          listEntries: async (): Promise<IncidentEntryInput[]> => {
            const entries = await listEntriesForWorkflows(req?.vaultId, { includeSecret: false });
            return entries.map((e) => ({
              id: e.id,
              path: e.path,
              vaultId: e.vaultId,
              type: e.type,
              tags: e.tags,
              brokerable: e.brokerable,
              updatedAt: e.updatedAt,
              metadata: e.metadata,
            }));
          },
        },
        req
      );
    }
  );

  // Guided workflows (Repo Onboarding for AI Agents)
  const approvedRepoDirectories = new Set<string>();
  const assertApprovedRepoDirectory = (rawPath: string): string => {
    if (typeof rawPath !== 'string' || !rawPath.trim()) {
      throw new PolicyViolationError('Repository directory path is required.');
    }
    const resolved = path.resolve(rawPath.trim());
    if (isSystemRootOrForbiddenPath(resolved)) {
      throw new PolicyViolationError(
        `Refusing to access OS root or system directory: "${resolved}".`
      );
    }
    if (!approvedRepoDirectories.has(normalizeDirectoryPath(resolved))) {
      throw new PolicyViolationError(
        'Repository directory must be selected using the Browse dialog before onboarding.'
      );
    }
    return resolved;
  };

  ipcMain.handle('workflows:select-repo-directory', async (event) => {
    const window = BrowserWindow.fromWebContents(event.sender);
    if (!window) return null;
    const result = await dialog.showOpenDialog(window, {
      title: 'Select Repository Directory',
      properties: ['openDirectory'],
    });
    if (result.canceled || !result.filePaths?.[0]) return null;
    const selected = path.resolve(result.filePaths[0]);
    if (isSystemRootOrForbiddenPath(selected)) {
      throw new PolicyViolationError(
        `Refusing to select OS root or system directory: "${selected}".`
      );
    }
    approvedRepoDirectories.add(normalizeDirectoryPath(selected));
    return selected;
  });

  ipcMain.handle('workflows:repo-onboarding-scan', async (_, dirPath: string) => {
    const safeDir = assertApprovedRepoDirectory(dirPath);
    const defaultVaultId = vaultRegistry.getDefault()?.id || vaultRegistry.listVaults()[0]?.id || 'default';
    return scanRepoForOnboarding(safeDir, {
      defaultVaultId,
      listVaultEntries: async () => {
        const vaults = vaultRegistry.listVaults();
        const allEntries: VaultEntrySummary[] = [];
        for (const v of vaults) {
          try {
            const entries = await vaultRegistry.listEntries(v.id);
            for (const entry of entries) {
              allEntries.push({
                ...entry,
                vaultId: entry.vaultId || v.id,
                handle: entry.handle || formatOpaqueHandle(v.id, entry.path || entry.id),
              });
            }
          } catch {
            // Skip locked or unavailable vault during scan
          }
        }
        return allEntries;
      },
      logger: console,
    });
  });

  ipcMain.handle(
    'workflows:repo-onboarding-preview',
    async (_, input: RepoOnboardingPreviewInput) => {
      const safeDir = assertApprovedRepoDirectory(input?.dirPath);
      return previewRepoOnboarding({
        ...input,
        dirPath: safeDir,
      });
    }
  );

  ipcMain.handle(
    'workflows:repo-onboarding-execute',
    async (event, plan: RepoOnboardingExecutePlan) => {
      const safeDir = assertApprovedRepoDirectory(plan?.dirPath);
      const ctx = buildRendererAccessContext(event);
      return executeRepoOnboarding(
        {
          ...plan,
          dirPath: safeDir,
        },
        {
          putVaultEntry: async (vaultId, entry) => {
            await vaultRegistry.putEntry(vaultId, entry, ctx);
          },
          setBrokerPolicy: async (handle, policy) => {
            const parsed = parseOpaqueHandle(handle);
            const saved = await getBrokerPolicyStore().setPolicy(parsed.canonical, policy);
            if (vaultRegistry.has(parsed.vaultId)) {
              const backend = vaultRegistry.get(parsed.vaultId);
              if (backend.supportsEncryptedIndex && backend instanceof VoidNativeBackend) {
                const trustedPolicies = await loadTrustedPoliciesForVault(parsed.vaultId);
                trustedPolicies[parsed.entryId] = {
                  brokerable: saved.brokerable,
                  allow_raw_read: saved.allow_raw_read,
                  allowed_hosts: [...saved.allowed_hosts],
                  inject_mode: saved.inject_mode,
                  ...(saved.header_template !== undefined ? { header_template: saved.header_template } : {}),
                  ...(saved.query_param !== undefined ? { query_param: saved.query_param } : {}),
                  require_touch: saved.require_touch,
                  max_lease_seconds: saved.max_lease_seconds,
                };
                await saveTrustedPoliciesForVault(parsed.vaultId, trustedPolicies);
              }
            }
            leaseManager.revokeForHandle(parsed.canonical);
            return saved;
          },
          logger: console,
        }
      );
    }
  );
}

async function listBrokerableEntriesForMain(): Promise<BrokerableEntryInfo[]> {
  const store = getBrokerPolicyStore();
  const vaults = vaultRegistry.listVaults();
  if (vaults.length === 0) {
    return store.listBrokerableEntries();
  }

  const candidates: BrokerableCandidateEntry[] = [];
  for (const vault of vaults) {
    try {
      const backend = vaultRegistry.get(vault.id);
      if (backend instanceof VoidNativeBackend && !backend.hasCachedIndex()) {
        continue;
      }
      const entries = await backend.list();
      const trustedPolicies = backend.supportsEncryptedIndex
        ? await loadTrustedPoliciesForVault(vault.id)
        : {};
      for (const summary of entries) {
        let entryPolicy: BrokerPolicy | undefined;
        if (backend.supportsEncryptedIndex) {
          if (backend instanceof VoidNativeBackend) {
            const pending = backend
              .getPendingPolicyEscalations()
              .find((esc) => esc.uuid === summary.id);
            entryPolicy = pending?.proposedPolicy ?? trustedPolicies[summary.id];
          } else {
            entryPolicy = trustedPolicies[summary.id];
          }
        }
        candidates.push({
          vaultId: vault.id,
          entryId: summary.id,
          path: summary.path,
          supportsEncryptedIndex: backend.supportsEncryptedIndex,
          entryPolicy,
          trustedPolicy: trustedPolicies[summary.id],
        });
      }
    } catch {
      // Skip locked or unavailable vaults cleanly
    }
  }

  // Include sidecar-only entries whose vault may not yet be mounted
  const seenHandles = new Set<string>();
  for (const c of candidates) {
    try {
      seenHandles.add(formatOpaqueHandle(c.vaultId, c.entryId));
    } catch {
      // Skip invalid candidate handles
    }
  }
  const fromCandidates = await store.listBrokerableEntries(candidates);
  const sidecarAll = await store.listBrokerableEntries();
  for (const entry of sidecarAll) {
    if (!seenHandles.has(entry.handle) && !vaultRegistry.has(entry.vaultId)) {
      fromCandidates.push(entry);
    }
  }
  return fromCandidates.sort((a, b) => a.handle.localeCompare(b.handle));
}

function createBrokerSubprocessDeps(): BrokerSubprocessDeps {
  return {
    getPolicy: async (handle) => {
      const parsed = parseOpaqueHandle(handle);
      return loadBrokerPolicyWithoutDecryption(parsed.vaultId, parsed.entryId);
    },
    hasValidLease: async (caller, handle, scope) => {
      const fp = buildCallerFingerprint(caller);
      const active =
        leaseManager.findActive(fp, handle, scope) ??
        leaseManager.findActive(fp, handle, 'env');
      return {
        valid: Boolean(active),
        touchVerified: Boolean(active?.touchVerified),
        ...(active ? { leaseId: active.leaseId } : {}),
      };
    },
    requestConsent: async (req) => {
      const res = await showGatekeeperPrompt({
        id: generateGatekeeperPromptId('broker'),
        mode: 'agent-consent',
        caller: req.caller,
        payload: {
          targetHandle: req.targetHandle,
          allowedHosts: req.allowedHosts,
          injectMode: 'env_subprocess',
          requestedTtlSeconds: req.requestedTtlSeconds,
          requireTouch: req.requireTouch,
          reason: req.reason,
        },
      });
      const approved = Boolean(
        res.ok &&
          (res.decision === 'approved' ||
            res.decision === 'approved_once' ||
            res.decision === 'approved_ttl')
      );
      if (
        approved &&
        res.decision === 'approved_ttl' &&
        typeof res.leaseTtlSeconds === 'number' &&
        res.leaseTtlSeconds > 0
      ) {
        leaseManager.grant({
          callerFingerprint: buildCallerFingerprint(req.caller),
          callerName:
            req.caller.processName ||
            req.caller.executablePath ||
            `pid:${req.caller.pid}`,
          callerPid: req.caller.pid,
          handle: req.targetHandle,
          scope: 'env',
          injectMode: 'env',
          ttlSeconds: res.leaseTtlSeconds,
          ...(req.requestedTtlSeconds > 0
            ? { maxLeaseSeconds: req.requestedTtlSeconds }
            : {}),
          touchVerified: Boolean(res.touchVerified),
        });
      }
      return {
        approved,
        touchVerified: Boolean(res.touchVerified),
        ...(res.leaseTtlSeconds !== undefined ? { leaseTtlSeconds: res.leaseTtlSeconds } : {}),
        ...(res.decision ? { decision: res.decision } : {}),
        ...(res.errorMessage ? { reason: res.errorMessage } : {}),
      };
    },
    resolveSecret: async (handle, caller) => {
      const parsed = parseOpaqueHandle(handle);
      const entry = await vaultRegistry.getEntry(parsed.vaultId, parsed.entryId, {
        caller: caller.processName || 'broker-subprocess',
        callerPid: caller.pid,
        purpose: 'broker-exec',
      });
      return entry.secret;
    },
    recordAudit: (event) => {
      recordAuditEvent({
        eventType: event.eventType,
        decision: event.decision,
        caller: {
          id: event.caller.processName || event.caller.executablePath || 'unknown',
          pid: event.caller.pid,
          ...(event.caller.executablePath ? { executablePath: event.caller.executablePath } : {}),
          verified: event.caller.verified,
        },
        targetHandle: event.targetHandle,
        touchVerified: event.touchVerified,
        ...(event.metadata ? { metadata: event.metadata } : {}),
      });
    },
  };
}

async function loadBrokerPolicyWithoutDecryption(
  vaultId: string,
  entryId: string
): Promise<CanonicalBrokerPolicy> {
  const canonical = formatOpaqueHandle(vaultId, entryId);
  const store = getBrokerPolicyStore();
  if (vaultRegistry.has(vaultId)) {
    const backend = vaultRegistry.get(vaultId);
    if (backend.supportsEncryptedIndex) {
      const trustedPolicies = await loadTrustedPoliciesForVault(vaultId);
      const trustedPolicy = trustedPolicies[entryId];
      let entryPolicy: BrokerPolicy | undefined;
      if (backend instanceof VoidNativeBackend) {
        const pending = backend
          .getPendingPolicyEscalations()
          .find((esc) => esc.uuid === entryId);
        entryPolicy = pending?.proposedPolicy ?? trustedPolicy;
      } else {
        entryPolicy = trustedPolicy;
      }
      const resolved = await store.resolvePolicy({
        handle: canonical,
        supportsEncryptedIndex: true,
        entryPolicy,
        trustedPolicy,
      });
      return resolved.policy;
    }
  }
  return store.getPolicy(canonical);
}

function createBrokerHttpProxyDeps(): BrokerHttpProxyDeps {
  return {
    loadPolicy: (vaultId, entryId) => loadBrokerPolicyWithoutDecryption(vaultId, entryId),
    resolveSecret: async (vaultId, entryId, caller) => {
      const entry = await vaultRegistry.getEntry(vaultId, entryId, {
        caller: caller.processName || 'broker-http-proxy',
        callerPid: caller.pid,
        purpose: 'broker-http-request',
      });
      return entry.secret;
    },
    requestConsent: async (req) => {
      return showGatekeeperPrompt({
        id: generateGatekeeperPromptId('broker'),
        mode: 'agent-consent',
        caller: req.caller,
        payload: {
          targetHandle: req.handle,
          allowedHosts: req.allowedHosts,
          injectMode: 'http_header',
          requestedTtlSeconds: req.requestedTtlSeconds,
          requireTouch: req.requireTouch,
          reason: `${req.method} ${req.url}`,
        },
      });
    },
    recordAudit: (event) => {
      recordAuditEvent({
        eventType: event.eventType,
        decision: event.decision,
        caller: {
          id: event.caller.processName || event.caller.executablePath || 'unknown',
          pid: event.caller.pid,
          ...(event.caller.executablePath ? { executablePath: event.caller.executablePath } : {}),
          verified: event.caller.verified,
        },
        targetHandle: event.targetHandle,
        touchVerified: event.touchVerified,
        ...(event.metadata ? { metadata: event.metadata } : {}),
      });
    },
    findLease: (caller, handle, scope) =>
      leaseManager.findActive(buildCallerFingerprint(caller), handle, scope),
    grantLease: (lease) =>
      leaseManager.grant({
        callerFingerprint: buildCallerFingerprint(lease.caller),
        callerName: lease.caller.processName || lease.caller.executablePath || `pid:${lease.caller.pid}`,
        callerPid: lease.caller.pid,
        handle: lease.handle,
        scope: lease.scope,
        injectMode: lease.injectMode,
        ttlSeconds: lease.ttlSeconds,
        touchVerified: lease.touchVerified,
        oneShot: lease.oneShot,
      }),
    parseHandle: parseOpaqueHandle,
    isHostAllowed,
    createScrubber: (secrets) => new SecretScrubber(secrets),
  };
}

// App lifecycle
if (hasSingleInstanceLock) {
app.whenReady().then(async () => {
  Menu.setApplicationMenu(null);
  currentConfig = loadConfig();
  aiOrchestrator.updateConfig(sanitizeAiConfig(currentConfig.ai));
  ensureEmbeddedMicroProviderRegistered();
  aiOrchestrator.registerProvider(
    new LocalRuntimeProvider({
      getConfig: () => aiOrchestrator.getConfig().localRuntime,
    })
  );
  aiOrchestrator.registerProvider(
    new CloudMetadataOnlyProvider({
      keyStore: getCloudKeyStore(),
      getConfig: () => aiOrchestrator.getConfig().cloudMetadata,
    })
  );

  if (!isPinentryOnly) {
    voidDropRamStore.configurePersistence({
      persistenceFilePath: path.join(app.getPath('userData'), 'void-drops.enc'),
      safeStorage,
      strictRamOnly: !!currentConfig.void_drop_security?.strict_ram_only,
    });
    voidDropRamStore.hydrateFromDisk();
  }

  const useDevServer = await checkDevServer();

  installCspHeaderHandler(session?.defaultSession, {
    isDev: useDevServer && !app.isPackaged,
  });

  if (isPinentryOnly) {
    createGatekeeperWindow(useDevServer);
    ipcMain.handle('config:load', async () => currentConfig);
    ipcMain.handle('pinentry:get-active', async () => activePinentryRequest);
    ipcMain.handle('pinentry:resize', async (_, height: number) => {
      resizeGatekeeperWindow(height);
    });
    ipcMain.handle('pinentry:respond', async (_, response: PinentryResponse) => {
      resolveActiveGatekeeperPrompt({
        ok: response.ok,
        decision: response.ok ? 'approved' : 'cancelled',
        ...(response.pin !== undefined ? { pin: response.pin } : {}),
        ...(response.errorCode !== undefined ? { errorCode: response.errorCode } : {}),
        ...(response.errorMessage !== undefined ? { errorMessage: response.errorMessage } : {}),
      });
    });
    ipcMain.handle('gatekeeper:get-active', async () => activeGatekeeperRequest);
    ipcMain.handle('gatekeeper:resize', async (_, height: number) => {
      resizeGatekeeperWindow(height);
    });
    ipcMain.handle('gatekeeper:respond', async (_, response: GatekeeperPromptResponse) => {
      resolveActiveGatekeeperPrompt(response);
    });

    cleanupLegacyPinentryRuntimeFile();
    const endpoint = gatekeeperEndpointArg || getGatekeeperEndpointPath();
    gatekeeperServer = new GatekeeperServer({
      endpoint,
      bridgeBinaryPath: getBundledGatekeeperIpcPath(app.isPackaged, process.resourcesPath),
      onPromptReceived: (action) => hardwareTouchController.onIncomingPrompt(action),
      onPrompt: (req) => showLegacyPinentryPrompt(req, req.caller),
      onShutdown: () => {
        const log = auditLog;
        if (!log) {
          quitApp();
          return;
        }
        Promise.race([
          log.flush(),
          new Promise<void>((resolve) => {
            const t = setTimeout(resolve, 1000);
            if (typeof t.unref === 'function') t.unref();
          }),
        ]).finally(() => quitApp());
      },
    });
    try {
      await gatekeeperServer.start();
    } catch (err) {
      console.error('Failed to start pinentry-only Gatekeeper server:', err);
      quitApp();
      return;
    }
    resetPinentryIdleTimer();
    return;
  }

  if (currentConfig.gopass_core.executable_path) {
    setGopassPath(currentConfig.gopass_core.executable_path);
  }
  registerConfiguredVaults(currentConfig);
  applyLoginSettings(currentConfig);

  const showSplash = process.env.E2E_TEST !== 'true' && process.env.VITEST !== 'true';

  setupIpcHandlers();

  // Show the Discord-style boot splash while initializing windows and checking for updates.
  if (showSplash) {
    createSplashWindow(useDevServer);
  }
  createTray();
  createQuickAccessWindow(useDevServer);
  createQuickCreateWindow(useDevServer);
  createDashboardWindow(useDevServer);
  createPwgenWindow(useDevServer);
  createGatekeeperWindow(useDevServer);
  registerGlobalShortcut();

  if (!process.env.VITEST && process.env.E2E_TEST !== 'true') {
    cleanupLegacyPinentryRuntimeFile();
    gatekeeperServer = new GatekeeperServer({
      endpoint: getGatekeeperEndpointPath(),
      bridgeBinaryPath: getBundledGatekeeperIpcPath(app.isPackaged, process.resourcesPath),
      onPromptReceived: (action) => hardwareTouchController.onIncomingPrompt(action),
      onPrompt: (req) => showLegacyPinentryPrompt(req, req.caller),
      onOriginReport: (report) => {
        const snap = originBridge.reportOrigin(report);
        return snap ? { ok: true, origin: snap.origin } : { ok: false, error: 'Invalid origin' };
      },
      onBrokerAction: createIpcBrokerRouter(
        {
          listBrokerable: () => listBrokerableEntriesForMain(),
          executeHttp: (req, caller) =>
            executeBrokeredHttpRequest(req, caller, createBrokerHttpProxyDeps()),
          executeSubprocess: (req, caller) =>
            executeBrokeredSubprocess(req, caller, createBrokerSubprocessDeps()),
        },
        { requireVerifiedCaller: true }
      ),
    });
    gatekeeperServer.start().catch((err) => {
      console.error('Failed to start Gatekeeper IPC server:', err);
    });

    probeYubiKeyTouchPolicies()
      .then((policies) => {
        if (policies.detected) {
          hardwareTouchController.setPolicy(policies.dec);
        }
      })
      .catch(() => {});

    reconcilePinentry(currentConfig, {
      appVersion: app.getVersion(),
      isPackaged: app.isPackaged,
      resourcesPath: process.resourcesPath,
      appPath: app.getAppPath(),
    })
      .then((result) => {
        if (result.configChanged) {
          saveConfig(currentConfig);
          dashboardWindow?.webContents.send('config:changed', currentConfig);
        }
      })
      .catch((err) => {
        console.error('Failed to reconcile Void pinentry:', err);
      });
  }

  // Handle OS theme changes dynamically
  nativeTheme.on('updated', () => {
    if (currentConfig.theme.mode === 'system') {
      updateAppIcons();
    }
  });

  // Notify renderer on OS wake/resume so Void Drop can re-establish signaling,
  // and purge sensitive clipboard/volatile state on lock-screen or suspend.
  // Only purge active Void Drops on lock/suspend when the user opts into purge_on_lock_or_suspend.
  if (powerMonitor && typeof powerMonitor.on === 'function') {
    powerMonitor.on('resume', () => {
      if (dashboardWindow && !dashboardWindow.isDestroyed()) {
        dashboardWindow.webContents.send('system:resume');
      }
    });
    powerMonitor.on('lock-screen', () => {
      handleSecurityLockOrSuspend();
      if (currentConfig?.void_drop_security?.purge_on_lock_or_suspend === true) {
        purgeVolatileVoidDrops();
      }
    });
    powerMonitor.on('suspend', () => {
      handleSecurityLockOrSuspend();
      if (currentConfig?.void_drop_security?.purge_on_lock_or_suspend === true) {
        purgeVolatileVoidDrops();
      }
    });
  }

  // Always surface the Dashboard after an update (even when show_dashboard_on_startup is false):
  // covers --post-update relaunches, Velopack onRestarted/onFirstRun hooks, and Apply-on-Quit version bumps.
  const currentAppVersion = typeof app.getVersion === 'function' ? app.getVersion() : currentConfig.version;
  const startupReveal = shouldShowDashboardOnStartup({
    showDashboardOnStartup: currentConfig.application.show_dashboard_on_startup,
    argv: process.argv,
    velopackHookTriggered: wasLaunchedAfterVelopackUpdate(),
    previousVersion: currentConfig.version,
    currentVersion: currentAppVersion,
    isPackaged: app.isPackaged,
  });
  const isPostUpdateBoot = Boolean(
    (app.isPackaged &&
      (process.argv.includes('--post-update') ||
        wasLaunchedAfterVelopackUpdate() ||
        startupReveal.versionChanged)) ||
      (voidUpdater.isSimulationMode(currentConfig) && process.argv.includes('--post-update'))
  );

  if (showSplash) {
    const bootResult = await voidUpdater.runBootUpdateCheck(currentConfig, {
      waitForSplashVisible: () => splashReadyPromise ?? Promise.resolve(),
      isPostUpdate: isPostUpdateBoot,
    });
    if (bootResult.shouldRestart) {
      return;
    }
    closeSplashWindow();
  }

  if (startupReveal.versionChanged) {
    currentConfig = { ...currentConfig, version: currentAppVersion };
    saveConfig(currentConfig);
  }
  if (startupReveal.show) {
    showDashboard();
  }
});
}

app.on('before-quit', () => {
  void cleanupPendingMigrationSession();
  leaseManager.purgeAll();
  cancelAllMicroDownloads();
  aiOrchestrator.clearVolatileState();
  docQaService.purgeAll();
  ingestionService.purgeAll();
  semanticIndexManager.purge();
  clipboardWatcher.stop();
  pasteGuard.purge();
  firewallInterceptController?.clear();
  dropPreflightScanner.purge();
  originBridge.clear();
  vaultRegistry.purgeAllVolatileState();
  voidDropRamStore.shutdown();
  voidUpdater.applyUpdateOnQuitIfPending();
});

app.on('will-quit', () => {
  leaseManager.purgeAll();
  cancelAllMicroDownloads();
  aiOrchestrator.clearVolatileState();
  docQaService.purgeAll();
  ingestionService.purgeAll();
  semanticIndexManager.purge();
  clipboardWatcher.stop();
  pasteGuard.purge();
  firewallInterceptController?.clear();
  dropPreflightScanner.purge();
  originBridge.clear();
  vaultRegistry.purgeAllVolatileState();
  voidDropRamStore.shutdown();
  globalShortcut.unregisterAll();
  clipboardSecurity.purgeIfOwned();
  fileTokenStore.clear();
  if (pinentryIdleTimer) {
    clearTimeout(pinentryIdleTimer);
    pinentryIdleTimer = null;
  }
  if (gatekeeperServer) {
    gatekeeperServer.stop().catch(() => {});
    gatekeeperServer = null;
  }
});

app.on('window-all-closed', () => {
  // Overridden to keep running in tray
  if (process.platform !== 'darwin') {
    // Keep alive for tray persistence
  }
});

// Clean exit handler
