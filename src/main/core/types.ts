export type EntryType = 'login' | 'note' | 'binary' | 'api_credential' | 'key';

export type VaultKind = 'gopass' | 'age-git' | 'void-native';

export type VcsKind = 'jj' | 'git';

export type SshAuthMode = 'void-managed' | 'system';

export type CryptoProviderKind = 'age' | 'openpgp';

export type SigningProviderKind = 'ed25519-ssh' | 'ml-dsa' | 'openpgp';

export interface BrokerPolicy {
  brokerable: boolean;
  allow_raw_read: boolean;
  allowed_hosts: string[];
  inject_mode?: 'http_header' | 'http_query' | 'env' | 'raw_break_glass' | 'raw';
  header_template?: string;
  query_param?: string;
  require_touch: boolean;
  max_lease_seconds: number;
}

export interface AccessContext {
  caller?: string;
  callerPid?: number;
  purpose?: string;
  userInitiated?: boolean;
  signal?: AbortSignal;
}

export interface RecipientInfo {
  id: string;
  label?: string;
  kind: 'age' | 'age-pq' | 'age-plugin' | 'openpgp' | 'unknown';
  algorithm?: string;
  isPostQuantum?: boolean;
  isHardwareBacked?: boolean;
}

export interface IdentityRef {
  id: string;
  label: string;
  provider: CryptoProviderKind | SigningProviderKind;
  publicKey?: string;
  plugin?: string;
  isHardwareBacked?: boolean;
  isPostQuantum?: boolean;
  metadata?: Record<string, string>;
}

export interface CryptoHealthCheck {
  id: string;
  severity: 'pass' | 'warn' | 'risk' | 'info';
  message: string;
  remediation?: string;
}

export interface CryptoHealthReport {
  provider: CryptoProviderKind;
  available: boolean;
  version?: string;
  supportsPQ: boolean;
  checks: CryptoHealthCheck[];
}

export interface DetachedSignature {
  algorithm: SigningProviderKind;
  signature: string;
  keyId?: string;
  publicKey?: string;
  armored?: boolean;
  createdAt: number;
}

export interface VcsInitOptions {
  preferredVcs?: VcsKind;
  defaultBranch?: string;
}

export interface VcsStatus {
  kind: VcsKind;
  repoPath: string;
  branch?: string;
  clean: boolean;
  ahead?: number;
  behind?: number;
  modifiedFiles: string[];
  hasConflicts: boolean;
  detail?: string;
}

export interface SyncResult {
  ok: boolean;
  kind: VcsKind;
  pulled?: boolean;
  pushed?: boolean;
  conflicts?: string[];
  mergedEntries?: number;
  pendingPolicyApprovals?: number;
  message?: string;
}

/**
 * Non-secret vault mount configuration persisted in config.json.
 * NEVER store raw `AGE-SECRET-KEY-*` private keys, secrets, or passphrases in VaultConfig.
 */
export interface VaultConfig {
  id: string;
  alias: string;
  kind: VaultKind;
  path: string;
  isDefault?: boolean;
  readOnly?: boolean;
  vcs?: VcsKind;
  autoSyncOnWrite?: boolean;
  remoteUrl?: string;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
  legacyExecutablePath?: string;
  legacyStoreAlias?: string;
  identityPaths?: string[];
  pluginIdentities?: string[];
  needsRotation?: boolean;
}

export interface VaultDescriptor {
  id: string;
  alias: string;
  kind: VaultKind;
  supportsEncryptedIndex: boolean;
  supportsNativePQ: boolean;
  readOnly?: boolean;
  isDefault?: boolean;
  vcs?: VcsKind;
  path?: string;
  needsRotation?: boolean;
  identityFileNames?: string[];
  indexLocked?: boolean;
  remoteUrl?: string;
  sshAuthMode?: SshAuthMode;
}

export interface VaultEntrySummary {
  id: string;
  path: string;
  type: EntryType;
  tags: string[];
  updatedAt: number;
  brokerable: boolean;
  vaultId?: string;
  handle?: string;
}

export interface VaultEntry extends VaultEntrySummary {
  secret: string;
  metadata: Record<string, string>;
  body: string;
  totpUri?: string;
  attachmentRef?: string;
  policy?: BrokerPolicy;
}

export interface MoveOperation {
  from: string;
  to: string;
}

export interface MoveBatchResult {
  moved: MoveOperation[];
  failed: Array<{ from: string; to: string; error: string }>;
}

export interface VaultBackend {
  readonly id: string;
  readonly kind: VaultKind;
  readonly supportsEncryptedIndex: boolean;
  readonly supportsNativePQ: boolean;
  list(): Promise<VaultEntrySummary[]>;
  get(id: string, ctx: AccessContext): Promise<VaultEntry>;
  put(entry: VaultEntry, ctx: AccessContext): Promise<void>;
  delete(id: string, ctx: AccessContext): Promise<void>;
  move?(
    fromId: string,
    toPath: string,
    ctx: AccessContext,
    options?: { force?: boolean }
  ): Promise<void>;
  readBinaryStream(id: string, ctx: AccessContext): Promise<NodeJS.ReadableStream>;
  writeBinaryStream(id: string, stream: NodeJS.ReadableStream, ctx: AccessContext): Promise<void>;
  sync(): Promise<void>;
  getRecipients(): Promise<RecipientInfo[]>;
  purgeVolatileState?(): void;
}

export interface CryptoProvider {
  readonly kind: CryptoProviderKind;
  readonly supportsPQ: boolean;
  encrypt(plaintext: Uint8Array, recipients: RecipientInfo[]): Promise<Uint8Array>;
  decrypt(ciphertext: Uint8Array, identity: IdentityRef, ctx: AccessContext): Promise<Uint8Array>;
  listIdentities(): Promise<IdentityRef[]>;
  healthCheck(): Promise<CryptoHealthReport>;
}

export interface SigningProvider {
  readonly kind: SigningProviderKind;
  signDetached(payload: Uint8Array, identity: IdentityRef, ctx: AccessContext): Promise<DetachedSignature>;
  verifyDetached(payload: Uint8Array, sig: DetachedSignature, pubKey: string): Promise<boolean>;
}

export interface VcsRemoteInfo {
  name: string;
  url: string;
}

export interface SshKeyInfo {
  keyId: string;
  keyPath: string;
  publicKeyPath: string;
  publicKey: string;
  fingerprint: string;
  algorithm: 'ed25519';
  created: boolean;
}

export interface GhCliStatus {
  available: boolean;
  authenticated: boolean;
  username?: string;
}

export interface GitHubRepoRef {
  owner: string;
  repo: string;
  sshUrl: string;
  deployKeysUrl: string;
}

export interface AddGitHubDeployKeyResult {
  ok: boolean;
  alreadyExists?: boolean;
  message?: string;
  deployKeysUrl?: string;
}

export interface VaultRemoteInfo {
  remoteUrl: string | null;
  remoteName?: string;
  sshAuthMode: SshAuthMode;
  sshKeyPath?: string;
  vcs?: VcsKind;
  githubRepo?: GitHubRepoRef | null;
  readmeExists?: boolean;
  readmeIsVoidManaged?: boolean;
  isNested?: boolean;
  relativeSubdir?: string;
}

export interface SetVaultRemoteOptions {
  vaultId: string;
  remoteUrl: string | null;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
  pushNow?: boolean;
  writeReadme?: boolean;
  overwriteReadme?: boolean;
}

export interface SetVaultRemoteResult {
  vault: VaultDescriptor;
  remote: VaultRemoteInfo;
  pushed?: boolean;
  syncError?: string;
  readmeWritten?: boolean;
  readmeSkippedExisting?: boolean;
}

export interface VaultReadmeStatus {
  exists: boolean;
  isVoidManaged: boolean;
  isNested: boolean;
  relativeSubdir?: string;
  previewMarkdown: string;
}

export interface PreviewVaultReadmeOptions {
  alias: string;
  kind: VaultKind;
  vcs?: VcsKind;
  path?: string;
  remoteUrl?: string | null;
}

export interface WriteVaultReadmeOptions {
  vaultId: string;
  overwrite?: boolean;
  commit?: boolean;
  syncAfter?: boolean;
}

export interface WriteVaultReadmeResult {
  ok: boolean;
  written: boolean;
  existedBefore: boolean;
  overwrote: boolean;
  skippedExisting: boolean;
  committed: boolean;
  commitError?: string;
  syncError?: string;
  isNested: boolean;
  relativeSubdir?: string;
}

export interface TestRemoteOptions {
  url: string;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
}

export interface TestRemoteResult {
  ok: boolean;
  reachable: boolean;
  empty?: boolean;
  refs?: string[];
  message?: string;
}

export interface CloneVaultOptions {
  remoteUrl: string;
  alias?: string;
  targetPath: string;
  vcs?: VcsKind;
  readOnly?: boolean;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
}

export interface CloneVaultResult {
  vault: VaultDescriptor;
  detectedKind: VaultKind;
  needsIdentityAttachment: boolean;
  remoteUrl: string;
}

export interface VcsSyncAdapter {
  readonly kind: VcsKind;
  detect(repoPath: string): Promise<boolean>;
  init(repoPath: string, options?: VcsInitOptions): Promise<void>;
  commit(repoPath: string, message: string): Promise<void>;
  commitFiles?(repoPath: string, relativePaths: string[], message: string): Promise<void>;
  sync(repoPath: string): Promise<SyncResult>;
  status(repoPath: string): Promise<VcsStatus>;
  push?(repoPath: string): Promise<SyncResult>;
  getRemote?(repoPath: string, remoteName?: string): Promise<string | null>;
  setRemote?(repoPath: string, url: string, remoteName?: string): Promise<void>;
  removeRemote?(repoPath: string, remoteName?: string): Promise<void>;
  testRemote?(url: string): Promise<TestRemoteResult>;
  clone?(url: string, targetPath: string): Promise<void>;
  readFileAtRevision?(
    repoPath: string,
    revision: 'base' | 'local' | 'remote',
    relativePath: string
  ): Promise<Uint8Array | null>;
}

export interface ParsedVaultHandle {
  vaultId: string;
  entryPath: string;
  raw: string;
}

export interface AgePluginSummary {
  name: string;
  binary: string;
  available: boolean;
  version?: string;
  recipientPrefix: string;
  setupGuide: string;
  downloadUrl?: string;
  platformSupported: boolean;
  pqCaveat?: string;
}

export interface VcsCapabilities {
  jjInstalled: boolean;
  defaultVcs: VcsKind;
  ageAvailable: boolean;
  ageBinary?: string;
  ageVersion?: string;
  ageSupportsPQ: boolean;
  gopassAvailable: boolean;
  gpgAvailable: boolean;
  plugins: AgePluginSummary[];
}

export interface CreateVaultOptions {
  alias: string;
  kind: VaultKind;
  path: string;
  vcs?: VcsKind;
  recipients?: string[];
  remoteUrl?: string;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
  pushOnCreate?: boolean;
  writeReadme?: boolean;
  overwriteReadme?: boolean;
}

export interface MountVaultOptions {
  alias: string;
  kind: VaultKind;
  path: string;
  readOnly?: boolean;
  vcs?: VcsKind;
}

export interface CliCommandSuggestion {
  label: string;
  command: string;
}

export interface TouchPolicySummary {
  dec: string;
  sig: string;
  aut: string;
  detected: boolean;
  ykmanAvailable?: boolean;
}

export interface GpgKeyInspection {
  keyId: string;
  uid: string;
  algorithm: string;
  expiration?: string;
  expired?: boolean;
  validity?: string;
  status?: 'valid' | 'expired' | 'revoked' | 'disabled' | 'invalid';
  encryptionSubkeyAlgorithm?: string;
  encryptionSubkeyExpiration?: string;
  encryptionSubkeyExpired?: boolean;
  touchPolicy?: TouchPolicySummary;
  recipientCount?: number | null;
  cliCommands: CliCommandSuggestion[];
}

export interface IdentityInventory {
  age: {
    available: boolean;
    binary?: string;
    version?: string;
    supportsPQ: boolean;
    identities: IdentityRef[];
    plugins: AgePluginSummary[];
    checks: CryptoHealthCheck[];
    yubikeyPqCaveat: string;
  };
  gpg: {
    available: boolean;
    version?: string;
    recipientCount: number | null;
    touchPolicy?: TouchPolicySummary;
    keys: GpgKeyInspection[];
    cliCommands: CliCommandSuggestion[];
  };
}

export interface RotateRecipientsResult {
  ok: boolean;
  rotatedEntries: number;
  binaryEntries: number;
  recipients: RecipientInfo[];
}

export interface PolicyEscalationSummary {
  uuid: string;
  path: string;
  previousPolicy?: BrokerPolicy;
  proposedPolicy: BrokerPolicy;
  reasons: string[];
  detectedAt: number;
}

export type MigrationTouchStrategy =
  | 'direct'
  | 'cached-burst'
  | 'auto-cache'
  | 'backup-key'
  | 'manual-tap';

export interface MigrationSourceTouchAssessment {
  hardwareCardDetected: boolean;
  decPolicy: 'on' | 'fixed' | 'cached' | 'cached-fixed' | 'off' | 'unknown';
  ykmanAvailable: boolean;
  entryCount: number;
  estimatedTapsDirect: number;
  estimatedTapsAccelerated: number;
  canAutoCache: boolean;
  isHardwareFixed: boolean;
  recommendedStrategy: MigrationTouchStrategy;
  summary: string;
}

export interface MigrationPreflightCheck {
  id: string;
  severity: 'pass' | 'warn' | 'fail' | 'info';
  message: string;
  detail?: string;
  actionToolId?: string;
}

export interface MigrationPreflightSummary {
  ok: boolean;
  sourceEntryCount: number;
  sourceBinaryCount: number;
  recipientCount: number;
  hasBackupRecipient: boolean;
  hasPqRecipient: boolean;
  targetPathEmpty: boolean;
  recommendFreshRepo: boolean;
  hndlExplanation: string;
  sourceTouchAssessment?: MigrationSourceTouchAssessment;
  sourceFolders?: string[];
  checks: MigrationPreflightCheck[];
  warnings: string[];
  blockers: string[];
}

export interface MigrationProgress {
  total: number;
  completed: number;
  currentPath: string;
  failed: number;
  binaryEntries: number;
  status: 'preflight' | 'migrating' | 'verifying' | 'completed' | 'cancelled' | 'failed';
  /** Fine-grained sub-stage label so large binary entries show active progress. */
  phase?: string;
  phaseKind?: 'preparing' | 'decrypting' | 'encrypting' | 'verifying' | 'committing' | 'restoring-yubikey';
  /** True when a hardware-gated decrypt appears to be waiting for a physical YubiKey tap. */
  waitingForTouch?: boolean;
  /** Seconds elapsed while waiting for the current YubiKey tap. */
  touchWaitSeconds?: number;
  /** 1-based attempt number when auto-retrying after a touch timeout. */
  retryAttempt?: number;
  /** Total attempts allowed when auto-retrying after a touch timeout. */
  maxRetryAttempts?: number;
}

export interface MigrationMismatch {
  id: string;
  path: string;
  sourceHash: string;
  targetHash: string;
  reason: string;
}

export interface MigrationEntryError {
  id: string;
  path: string;
  message: string;
}

export interface MigrationResult {
  ok: boolean;
  totalEntries: number;
  migratedEntries: number;
  binaryEntries: number;
  verifiedParity: boolean;
  mismatches: MigrationMismatch[];
  cancelled: boolean;
  sourceDigest: string;
  targetDigest: string;
  errors: MigrationEntryError[];
  touchPolicyChanged?: boolean;
  touchPolicyRestored?: boolean;
  touchRestoreError?: string;
  usedStrategy?: MigrationTouchStrategy;
  /** Non-empty when partial progress is safely staged and ready for retry or partial finalization. */
  retryableSessionId?: string;
  /** Number of entries currently staged in the retryable session. */
  stagedEntryCount?: number;
  /** True when the target vault was atomically committed and mounted. */
  targetCommitted?: boolean;
  sourceEntryDigests?: Array<{ path: string; hash: string }>;
  targetEntryDigests?: Array<{ path: string; hash: string }>;
}

export interface MigrationRetryFailedIpcRequest {
  sessionId: string;
  yubikeyAdminPin?: string;
}

export interface MigrationSessionIpcRequest {
  sessionId: string;
}

export interface MigrationFinalizePartialIpcResponse {
  ok: boolean;
  targetVault?: VaultDescriptor;
  migratedEntries: number;
  totalEntries: number;
}

export interface MigrationPreflightIpcRequest {
  sourceVaultId: string;
  targetPath: string;
  targetKind?: 'void-native' | 'age-git';
  vcs?: VcsKind;
  recipients: string[];
  hasBackupRecipientConfirmed?: boolean;
  inPlaceRequested?: boolean;
  identityFileToken?: string;
}

export interface MigrationRunIpcRequest {
  sourceVaultId: string;
  targetAlias: string;
  targetPath: string;
  targetKind: 'void-native' | 'age-git';
  vcs?: VcsKind;
  recipients: string[];
  hasBackupRecipientConfirmed?: boolean;
  identityFileToken?: string;
  /** Optional hardware identity stub token (e.g. YubiKey) to bind as the active vault unlock identity after parity passes. */
  postMigrationIdentityFileToken?: string;
  touchStrategy?: MigrationTouchStrategy;
  /** OpenPGP Admin PIN used strictly in RAM for temporary `auto-cache` toggle; never persisted or logged. */
  yubikeyAdminPin?: string;
  /** Opaque FileTokenStore token for an offline GPG backup key imported into an isolated ephemeral GNUPGHOME. */
  backupGpgKeyToken?: string;
  /** Optional top-level folder prefixes to migrate incrementally. */
  folderPrefixes?: string[];
  /** Optional remote repository URL to attach to the migrated vault. */
  remoteUrl?: string;
  sshAuthMode?: SshAuthMode;
  sshKeyPath?: string;
  pushAfterMigration?: boolean;
  /** Optional flag to generate/overwrite README.md at the root of the migrated vault. */
  writeReadme?: boolean;
  overwriteReadme?: boolean;
}

export interface MigrationRunIpcResponse {
  result: MigrationResult;
  targetVault?: VaultDescriptor;
}

export interface GenerateAgePqKeyRequest {
  kind: 'primary' | 'recovery';
  vaultAlias?: string;
}

export interface GenerateAgePqKeyResult {
  ok: boolean;
  canceled?: boolean;
  kind: 'primary' | 'recovery';
  recipient?: string;
  fileName?: string;
  fileToken?: string;
  /** Opaque SHA-256 hash of the drive/mount root so UI can nudge if USB #1 and USB #2 are the same device without exposing paths. */
  locationKey?: string;
  error?: string;
}

export interface IdentityFileInspectionResult {
  ok: boolean;
  fileName: string;
  derivedRecipients: string[];
  isPostQuantum: boolean;
  pluginName?: string;
  requiresInteractivePlugin?: boolean;
  error?: string;
}

export interface YubiKeyAgeSlotInfo {
  serial: string;
  slot: string;
  name: string;
  recipient: string;
  isPostQuantum: boolean;
  pinPolicy?: string;
  touchPolicy?: string;
  createdAt?: string;
}

export interface YubiKeyListResult {
  available: boolean;
  connected: boolean;
  slots: YubiKeyAgeSlotInfo[];
  error?: string;
}

export interface YubiKeyUseExistingRequest {
  serial?: string;
  slot?: string;
  recipient: string;
}

export interface YubiKeyUseExistingResult {
  ok: boolean;
  recipient?: string;
  fileName?: string;
  fileToken?: string;
  error?: string;
}

export interface YubiKeyProvisionStartRequest {
  name?: string;
}

export type YubiKeyProvisionEvent =
  | { type: 'status'; message: string }
  | { type: 'prompt-pin'; message: string; mentionsDefaultPin: boolean; detail?: string }
  | { type: 'prompt-new-pin'; message: string; detail?: string }
  | { type: 'prompt-repeat-pin'; message: string; detail?: string }
  | { type: 'prompt-puk'; message: string; mentionsDefaultPuk?: boolean; detail?: string }
  | { type: 'prompt-confirm'; message: string }
  | { type: 'prompt-touch'; message: string }
  | {
      type: 'completed';
      message: string;
      recipient: string;
      fileName: string;
      fileToken?: string;
      slot?: YubiKeyAgeSlotInfo;
    }
  | { type: 'cancelled'; message: string }
  | { type: 'error'; message: string; fallbackCommand?: string };

export interface VaultTestUnlockResult {
  ok: boolean;
  testedPath?: string;
  error?: string;
}

export interface ReleaseNotesInfo {
  ok: boolean;
  version: string;
  tagName?: string;
  title?: string;
  body?: string;
  publishedAt?: string;
  url: string;
  allReleasesUrl: string;
  error?: string;
}
