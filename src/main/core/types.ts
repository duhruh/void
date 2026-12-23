export type EntryType = 'login' | 'note' | 'binary' | 'api_credential' | 'key';

export type VaultKind = 'gopass' | 'age-git' | 'void-native';

export type VcsKind = 'jj' | 'git';

export type CryptoProviderKind = 'age' | 'openpgp';

export type SigningProviderKind = 'ed25519-ssh' | 'ml-dsa' | 'openpgp';

export interface BrokerPolicy {
  brokerable: boolean;
  allow_raw_read: boolean;
  allowed_hosts: string[];
  inject_mode?: 'http_header' | 'env' | 'raw';
  header_template?: string;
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
  attachmentRef?: string;
  policy?: BrokerPolicy;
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

export interface VcsSyncAdapter {
  readonly kind: VcsKind;
  detect(repoPath: string): Promise<boolean>;
  init(repoPath: string, options?: VcsInitOptions): Promise<void>;
  commit(repoPath: string, message: string): Promise<void>;
  sync(repoPath: string): Promise<SyncResult>;
  status(repoPath: string): Promise<VcsStatus>;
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
