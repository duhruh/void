/**
 * Core pluggable AI interfaces and data-boundary types for Void v3 (RFC 0002 §2 & §3).
 *
 * Hard invariant: AI is never in the authorization allow-path.
 * Tier 0 data (raw passwords, private keys, TOTP seeds, recovery passphrases,
 * active signing/decryption buffers, aesKeyHex) is never passed to any AiProvider.
 */

export type AiDataTier = 1 | 2;

export type AiCapability =
  | 'embed'
  | 'classify_secret'
  | 'summarize_intent'
  | 'ingest_entry'
  | 'draft_policy'
  | 'doc_qa'
  | 'briefing_digest';

export const ALL_AI_CAPABILITIES: readonly AiCapability[] = [
  'embed',
  'classify_secret',
  'summarize_intent',
  'ingest_entry',
  'draft_policy',
  'doc_qa',
  'briefing_digest',
] as const;

export type AiProviderKind =
  | 'disabled'
  | 'embedded-micro'
  | 'local-runtime'
  | 'cloud-metadata';

export type AiProviderLocality = 'none' | 'on-device' | 'cloud';

export type LocalRuntimeKind =
  | 'auto'
  | 'ollama'
  | 'lm-studio'
  | 'llama-cpp'
  | 'os-npu';

export interface AiRequestContext {
  tier: AiDataTier;
  capability: AiCapability;
  /** Forced false for Tier 1 inside AiOrchestrator regardless of caller input. */
  allowCloud: boolean;
  signal?: AbortSignal;
}

export interface AiProvider {
  readonly id: string;
  readonly kind: AiProviderKind;
  readonly locality: AiProviderLocality;
  readonly capabilities: AiCapability[];

  isAvailable(): Promise<boolean>;
  embed(texts: string[], ctx: AiRequestContext): Promise<number[][]>;
  completeStructured<T>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: AiRequestContext
  ): Promise<T>;
  streamText(
    systemPrompt: string,
    userPayload: string,
    ctx: AiRequestContext
  ): AsyncIterable<string>;
}

export interface SemanticIndexAdapter {
  load(vaultId: string): Promise<void>;
  upsert(entryId: string, nonSecretSummary: string, vector: number[]): Promise<void>;
  remove(entryId: string): Promise<void>;
  search(
    queryVector: number[],
    topK: number
  ): Promise<Array<{ entryId: string; score: number }>>;
  /** Writes ai-index.age strictly via the VaultBackend CryptoProvider. */
  persistEncrypted(): Promise<void>;
}

export interface PasteGuardDecision {
  action: 'allow' | 'warn';
  /** Opaque void:// handles (never raw plaintext in logs or UI alerts). */
  matchedHandles: string[];
  /** e.g., ["openai_api_key", "vault_password"] */
  detectedTypes: string[];
  targetApp: string;
  targetOrigin?: string;
  reason: string;
  /** Redacted string or void:// handle. */
  suggestedReplacement?: string;
}

export interface BrokerIntentSummary {
  /** 1-line plain-English action description. */
  summary: string;
  riskLevel: 'low' | 'medium' | 'high';
  /** e.g., ["host_mismatch", "large_encoded_body", "read_only"] */
  signals: string[];
  suggestedPolicyPatch?: Record<string, unknown>;
}

export interface IngestedEntryDraft {
  path: string;
  type: 'login' | 'note' | 'api_credential' | 'key';
  tags: string[];
  metadata: Record<string, string>;
  body: string;
  confidence: number;
  /** e.g., ["duplicate_domain_detected", "contains_recovery_codes"] */
  warnings: string[];
}

export interface EmbeddedMicroConfig {
  enabled: boolean;
  modelId?: string;
  /** Pinned SHA-256 hash verified during on-demand download (#82 / Decision #4). */
  verifiedSha256?: string;
}

export interface LocalRuntimeConfig {
  kind: LocalRuntimeKind;
  baseUrl?: string;
  model?: string;
}

export interface CloudMetadataConfig {
  enabled: boolean;
  provider?: string;
  model?: string;
  /**
   * Capabilities explicitly confirmed by the user for Tier-2 sanitized cloud egress
   * (#83 / Decision #5: per-capability first-use confirmation modal).
   */
  confirmedCapabilities: AiCapability[];
}

/**
 * Non-secret AI configuration safe to persist in config.json and expose to renderer.
 * Provider API keys and secrets are strictly forbidden here.
 */
export interface AiConfig {
  enabled: boolean;
  tier1Provider: 'disabled' | 'embedded-micro';
  tier2Provider: 'disabled' | 'local-runtime' | 'cloud-metadata';
  embeddedMicro?: EmbeddedMicroConfig;
  localRuntime?: LocalRuntimeConfig;
  cloudMetadata?: CloudMetadataConfig;
}

export const DEFAULT_AI_CONFIG: AiConfig = {
  enabled: false,
  tier1Provider: 'disabled',
  tier2Provider: 'disabled',
  embeddedMicro: {
    enabled: false,
  },
  localRuntime: {
    kind: 'auto',
  },
  cloudMetadata: {
    enabled: false,
    confirmedCapabilities: [],
  },
};

export interface AiProviderSummary {
  id: string;
  kind: AiProviderKind;
  locality: AiProviderLocality;
  capabilities: AiCapability[];
  available: boolean;
}

export interface AiStatusSnapshot {
  enabled: boolean;
  activeTier1ProviderId: string;
  activeTier2ProviderId: string;
  /** True when a cloud provider is configured and enabled for opted-in Tier-2 tasks. */
  cloudActive: boolean;
  providers: AiProviderSummary[];
}

export type AiSecurityErrorCode =
  | 'TIER_0_FORBIDDEN'
  | 'CLOUD_FORBIDDEN_FOR_TIER_1'
  | 'CLOUD_NOT_OPTED_IN'
  | 'CLOUD_CAPABILITY_UNCONFIRMED'
  | 'PROVIDER_UNAVAILABLE'
  | 'CAPABILITY_UNSUPPORTED'
  | 'INVALID_PAYLOAD'
  | 'ABORTED';

export class AiSecurityError extends Error {
  readonly code: AiSecurityErrorCode;

  constructor(code: AiSecurityErrorCode, message: string) {
    super(message);
    this.name = 'AiSecurityError';
    this.code = code;
    Object.setPrototypeOf(this, AiSecurityError.prototype);
  }
}

export interface AiScrubResult {
  text: string;
  replacements: number;
  redactedCategories: string[];
}

export interface AiStreamEvent {
  streamId: string;
  type: 'chunk' | 'done' | 'error';
  chunk?: string;
  error?: string;
  code?: AiSecurityErrorCode;
}
