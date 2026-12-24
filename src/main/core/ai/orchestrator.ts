import * as crypto from 'crypto';
import { DisabledProvider, DISABLED_PROVIDER_ID } from './disabledProvider';
import { sanitizeAiOutputText } from './promptIsolation';
import { detectTier0Markers, scrubForCloud } from './scrubber';
import {
  ALL_AI_CAPABILITIES,
  AiSecurityError,
  DEFAULT_AI_CONFIG,
  type AiCapability,
  type AiConfig,
  type AiDataTier,
  type AiProvider,
  type AiProviderSummary,
  type AiRequestContext,
  type AiStatusSnapshot,
} from './types';

export type ActiveSecretsSupplier = () => readonly string[] | Promise<readonly string[]>;

export interface AiOrchestratorOptions {
  initialConfig?: AiConfig;
  activeSecretsSupplier?: ActiveSecretsSupplier;
}

const VALID_CAPABILITIES = new Set<AiCapability>(ALL_AI_CAPABILITIES);
const VALID_TIERS = new Set<AiDataTier>([1, 2]);

function cloneConfig(config: AiConfig): AiConfig {
  return {
    enabled: config.enabled,
    tier1Provider: config.tier1Provider,
    tier2Provider: config.tier2Provider,
    ...(config.embeddedMicro ? { embeddedMicro: { ...config.embeddedMicro } } : {}),
    ...(config.localRuntime ? { localRuntime: { ...config.localRuntime } } : {}),
    ...(config.cloudMetadata
      ? {
          cloudMetadata: {
            ...config.cloudMetadata,
            confirmedCapabilities: [...(config.cloudMetadata.confirmedCapabilities || [])],
          },
        }
      : {}),
  };
}

function normalizeContext(ctx: AiRequestContext): AiRequestContext {
  if (!ctx || typeof ctx !== 'object') {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Missing AI request context.');
  }
  if (!VALID_TIERS.has(ctx.tier)) {
    throw new AiSecurityError(
      'TIER_0_FORBIDDEN',
      `Data tier ${String((ctx as { tier?: unknown }).tier)} is strictly forbidden from all AI providers.`
    );
  }
  if (!VALID_CAPABILITIES.has(ctx.capability)) {
    throw new AiSecurityError(
      'CAPABILITY_UNSUPPORTED',
      `Unknown AI capability: ${String(ctx.capability)}.`
    );
  }
  // Hard invariant: Tier 1 can NEVER route to cloud regardless of caller flag.
  return {
    tier: ctx.tier,
    capability: ctx.capability,
    allowCloud: ctx.tier === 1 ? false : Boolean(ctx.allowCloud),
    signal: ctx.signal,
  };
}

/**
 * Trusted main-process policy gate mediating all AI provider access (RFC 0002 §2 & §3).
 *
 * Enforces:
 * - Tier 0 data is strictly blocked from all providers.
 * - Tier 1 requests force allowCloud=false and accept on-device providers only.
 * - Tier 2 defaults to on-device; cloud egress requires explicit opt-in, per-capability
 *   confirmation (Decision #5), Tier-0 marker rejection, and deterministic scrubbing.
 * - AI is never in the authorization allow-path.
 */
export class AiOrchestrator {
  private readonly providers = new Map<string, AiProvider>();
  private readonly disabledProvider = new DisabledProvider();
  private readonly activeStreams = new Map<string, AbortController>();
  private config: AiConfig;
  private activeSecretsSupplier?: ActiveSecretsSupplier;

  constructor(options: AiOrchestratorOptions = {}) {
    this.config = cloneConfig(options.initialConfig ?? DEFAULT_AI_CONFIG);
    this.activeSecretsSupplier = options.activeSecretsSupplier;
    this.providers.set(this.disabledProvider.id, this.disabledProvider);
  }

  registerProvider(provider: AiProvider): void {
    if (!provider || !provider.id) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Provider must have a non-empty id.');
    }
    this.providers.set(provider.id, provider);
  }

  unregisterProvider(id: string): boolean {
    if (id === DISABLED_PROVIDER_ID) return false;
    return this.providers.delete(id);
  }

  getConfig(): AiConfig {
    return cloneConfig(this.config);
  }

  updateConfig(nextConfig: AiConfig): AiConfig {
    this.config = cloneConfig(nextConfig);
    return this.getConfig();
  }

  confirmCloudCapability(capability: AiCapability): AiConfig {
    if (!VALID_CAPABILITIES.has(capability)) {
      throw new AiSecurityError(
        'CAPABILITY_UNSUPPORTED',
        `Unknown AI capability: ${String(capability)}.`
      );
    }
    const existing = new Set<AiCapability>(
      this.config.cloudMetadata?.confirmedCapabilities ?? []
    );
    existing.add(capability);
    this.config = {
      ...this.config,
      cloudMetadata: {
        ...(this.config.cloudMetadata ?? { enabled: false, confirmedCapabilities: [] }),
        confirmedCapabilities: Array.from(existing),
      },
    };
    return this.getConfig();
  }

  revokeCloudCapability(capability: AiCapability): AiConfig {
    const remaining = (this.config.cloudMetadata?.confirmedCapabilities ?? []).filter(
      (cap) => cap !== capability
    );
    this.config = {
      ...this.config,
      cloudMetadata: {
        ...(this.config.cloudMetadata ?? { enabled: false, confirmedCapabilities: [] }),
        confirmedCapabilities: remaining,
      },
    };
    return this.getConfig();
  }

  setActiveSecretsSupplier(supplier?: ActiveSecretsSupplier): void {
    this.activeSecretsSupplier = supplier;
  }

  async listProviders(): Promise<AiProviderSummary[]> {
    const summaries: AiProviderSummary[] = [];
    for (const provider of this.providers.values()) {
      let available = false;
      try {
        available = await provider.isAvailable();
      } catch {
        available = false;
      }
      summaries.push({
        id: provider.id,
        kind: provider.kind,
        locality: provider.locality,
        capabilities: [...provider.capabilities],
        available,
      });
    }
    return summaries;
  }

  async getStatusSnapshot(): Promise<AiStatusSnapshot> {
    const providers = await this.listProviders();
    const activeTier1 = this.config.enabled
      ? this.findProviderByKind(this.config.tier1Provider)?.id ?? DISABLED_PROVIDER_ID
      : DISABLED_PROVIDER_ID;
    const activeTier2 = this.config.enabled
      ? this.findProviderByKind(this.config.tier2Provider)?.id ?? DISABLED_PROVIDER_ID
      : DISABLED_PROVIDER_ID;
    const cloudActive =
      this.config.enabled &&
      this.config.tier2Provider === 'cloud-metadata' &&
      Boolean(this.config.cloudMetadata?.enabled);

    return {
      enabled: this.config.enabled,
      activeTier1ProviderId: activeTier1,
      activeTier2ProviderId: activeTier2,
      cloudActive,
      providers,
    };
  }

  private findProviderByKind(kind: AiProvider['kind']): AiProvider | undefined {
    for (const provider of this.providers.values()) {
      if (provider.kind === kind) return provider;
    }
    return undefined;
  }

  private findLocalFallbackForTier2(capability: AiCapability): AiProvider | undefined {
    for (const provider of this.providers.values()) {
      if (provider.locality === 'on-device' && provider.capabilities.includes(capability)) {
        return provider;
      }
    }
    return undefined;
  }

  private async resolveProvider(ctx: AiRequestContext): Promise<AiProvider> {
    if (!this.config.enabled) {
      throw new AiSecurityError('PROVIDER_UNAVAILABLE', 'AI features are disabled.');
    }

    if (ctx.tier === 1) {
      const targetKind = this.config.tier1Provider;
      const configured =
        targetKind !== 'disabled' ? this.findProviderByKind(targetKind) : undefined;

      // Check configured Tier-1 provider first, then fall back to an explicitly configured
      // on-device local-runtime (e.g., Ollama / LM Studio / OS NPU for ingest_entry / doc_qa).
      if (configured) {
        if (configured.locality !== 'on-device') {
          throw new AiSecurityError(
            'CLOUD_FORBIDDEN_FOR_TIER_1',
            'Tier-1 data may only be processed by on-device AI providers.'
          );
        }
        if (configured.capabilities.includes(ctx.capability) && (await configured.isAvailable())) {
          return configured;
        }
      }

      const tier2Local =
        this.config.tier2Provider === 'local-runtime'
          ? this.findProviderByKind('local-runtime')
          : undefined;
      if (tier2Local) {
        if (tier2Local.locality !== 'on-device') {
          throw new AiSecurityError(
            'CLOUD_FORBIDDEN_FOR_TIER_1',
            'Tier-1 data may only be processed by on-device AI providers.'
          );
        }
        if (
          tier2Local.capabilities.includes(ctx.capability) &&
          (await tier2Local.isAvailable())
        ) {
          return tier2Local;
        }
      }

      if (targetKind === 'disabled' && !tier2Local) {
        throw new AiSecurityError('PROVIDER_UNAVAILABLE', 'No Tier-1 local AI provider is enabled.');
      }

      // Check if caller attempted to select a cloud provider for Tier 1 via misconfig
      const anyMatching = this.findProviderByKind('cloud-metadata');
      if (
        !configured &&
        !tier2Local &&
        anyMatching &&
        this.config.tier2Provider === 'cloud-metadata'
      ) {
        throw new AiSecurityError(
          'CLOUD_FORBIDDEN_FOR_TIER_1',
          'Cloud providers are strictly forbidden for Tier-1 data.'
        );
      }

      if (configured && !configured.capabilities.includes(ctx.capability)) {
        throw new AiSecurityError(
          'CAPABILITY_UNSUPPORTED',
          `On-device provider "${configured.id}" does not support "${ctx.capability}".`
        );
      }

      throw new AiSecurityError(
        'PROVIDER_UNAVAILABLE',
        `No available on-device provider supports "${ctx.capability}".`
      );
    }

    // Tier 2: Local default; cloud strictly requires explicit opt-in + per-capability confirmation.
    const configuredTier2 = this.findProviderByKind(this.config.tier2Provider);

    if (configuredTier2 && configuredTier2.locality === 'on-device') {
      if (!configuredTier2.capabilities.includes(ctx.capability)) {
        throw new AiSecurityError(
          'CAPABILITY_UNSUPPORTED',
          `Provider "${configuredTier2.id}" does not support "${ctx.capability}".`
        );
      }
      if (!(await configuredTier2.isAvailable())) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Provider "${configuredTier2.id}" is currently unavailable.`
        );
      }
      return configuredTier2;
    }

    if (configuredTier2 && configuredTier2.locality === 'cloud') {
      // If caller did not opt in per-request, prefer on-device fallback if one is available.
      if (!ctx.allowCloud) {
        const localFallback = this.findLocalFallbackForTier2(ctx.capability);
        if (localFallback && (await localFallback.isAvailable())) {
          return localFallback;
        }
        throw new AiSecurityError(
          'CLOUD_NOT_OPTED_IN',
          'Cloud metadata AI requires explicit allowCloud opt-in.'
        );
      }
      if (!this.config.cloudMetadata?.enabled) {
        throw new AiSecurityError(
          'CLOUD_NOT_OPTED_IN',
          'Cloud metadata AI is disabled in Settings.'
        );
      }
      const confirmed = this.config.cloudMetadata.confirmedCapabilities ?? [];
      if (!confirmed.includes(ctx.capability)) {
        throw new AiSecurityError(
          'CLOUD_CAPABILITY_UNCONFIRMED',
          `Cloud metadata AI requires first-use confirmation for capability "${ctx.capability}".`
        );
      }
      if (!configuredTier2.capabilities.includes(ctx.capability)) {
        throw new AiSecurityError(
          'CAPABILITY_UNSUPPORTED',
          `Cloud provider "${configuredTier2.id}" does not support "${ctx.capability}".`
        );
      }
      if (!(await configuredTier2.isAvailable())) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Cloud provider "${configuredTier2.id}" is currently unavailable.`
        );
      }
      return configuredTier2;
    }

    // tier2Provider is disabled — still allow local on-device Tier-1 provider for supported Tier-2 tasks
    if (this.config.tier1Provider !== 'disabled') {
      const localTier1 = this.findProviderByKind(this.config.tier1Provider);
      if (
        localTier1 &&
        localTier1.locality === 'on-device' &&
        localTier1.capabilities.includes(ctx.capability) &&
        (await localTier1.isAvailable())
      ) {
        return localTier1;
      }
    }

    throw new AiSecurityError(
      'PROVIDER_UNAVAILABLE',
      `No AI provider is configured for Tier-2 capability "${ctx.capability}".`
    );
  }

  private async prepareCloudPayload(input: string): Promise<string> {
    const markers = detectTier0Markers(input);
    if (markers.length > 0) {
      throw new AiSecurityError(
        'TIER_0_FORBIDDEN',
        `Blocked cloud request containing Tier-0 material markers: ${markers.join(', ')}.`
      );
    }
    const secrets = this.activeSecretsSupplier ? await this.activeSecretsSupplier() : [];
    return scrubForCloud(input, secrets).text;
  }

  private assertNotAborted(signal?: AbortSignal): void {
    if (signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'AI request was aborted.');
    }
  }

  async embed(texts: string[], ctx: AiRequestContext): Promise<number[][]> {
    const normalizedCtx = normalizeContext(ctx);
    this.assertNotAborted(normalizedCtx.signal);

    if (!Array.isArray(texts)) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'embed texts must be an array of strings.');
    }

    const provider = await this.resolveProvider(normalizedCtx);
    let safeTexts = texts.map((t) => (typeof t === 'string' ? t : ''));

    if (provider.locality === 'cloud') {
      safeTexts = await Promise.all(safeTexts.map((t) => this.prepareCloudPayload(t)));
    }

    return provider.embed(safeTexts, normalizedCtx);
  }

  async completeStructured<T>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: AiRequestContext
  ): Promise<T> {
    const normalizedCtx = normalizeContext(ctx);
    this.assertNotAborted(normalizedCtx.signal);

    if (
      typeof systemPrompt !== 'string' ||
      typeof userPayload !== 'string' ||
      typeof schemaId !== 'string' ||
      !schemaId.trim()
    ) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Invalid completeStructured parameters.');
    }

    const provider = await this.resolveProvider(normalizedCtx);
    let safeSystem = systemPrompt;
    let safeUser = userPayload;

    if (provider.locality === 'cloud') {
      safeSystem = await this.prepareCloudPayload(systemPrompt);
      safeUser = await this.prepareCloudPayload(userPayload);
    }

    return provider.completeStructured<T>(safeSystem, safeUser, schemaId, normalizedCtx);
  }

  async *streamText(
    systemPrompt: string,
    userPayload: string,
    ctx: AiRequestContext
  ): AsyncIterable<string> {
    const normalizedCtx = normalizeContext(ctx);
    this.assertNotAborted(normalizedCtx.signal);

    if (typeof systemPrompt !== 'string' || typeof userPayload !== 'string') {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Invalid streamText parameters.');
    }

    const provider = await this.resolveProvider(normalizedCtx);
    let safeSystem = systemPrompt;
    let safeUser = userPayload;

    if (provider.locality === 'cloud') {
      safeSystem = await this.prepareCloudPayload(systemPrompt);
      safeUser = await this.prepareCloudPayload(userPayload);
    }

    for await (const chunk of provider.streamText(safeSystem, safeUser, normalizedCtx)) {
      this.assertNotAborted(normalizedCtx.signal);
      yield sanitizeAiOutputText(chunk);
    }
  }

  /**
   * Registers an AbortController for an IPC-managed stream and returns its opaque streamId.
   */
  createManagedStream(externalSignal?: AbortSignal): {
    streamId: string;
    controller: AbortController;
  } {
    const streamId = crypto.randomBytes(12).toString('hex');
    const controller = new AbortController();
    if (externalSignal) {
      if (externalSignal.aborted) {
        controller.abort();
      } else {
        externalSignal.addEventListener('abort', () => controller.abort(), { once: true });
      }
    }
    this.activeStreams.set(streamId, controller);
    return { streamId, controller };
  }

  releaseManagedStream(streamId: string): void {
    this.activeStreams.delete(streamId);
  }

  cancelStream(streamId: string): boolean {
    const controller = this.activeStreams.get(streamId);
    if (!controller) return false;
    controller.abort();
    this.activeStreams.delete(streamId);
    return true;
  }

  /**
   * Aborts all in-flight streams and clears volatile orchestrator state.
   * Called on lock-screen, suspend, before-quit, and will-quit.
   */
  clearVolatileState(): number {
    let aborted = 0;
    for (const controller of this.activeStreams.values()) {
      controller.abort();
      aborted++;
    }
    this.activeStreams.clear();
    return aborted;
  }
}
