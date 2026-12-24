import * as crypto from 'crypto';
import type { ModelDownloader } from './modelDownloader';
import {
  getDefaultMicroModel,
  type MicroModelCapability,
  type MicroModelManifestEntry,
} from './modelManifest';
import { detectTier0Markers } from './scrubber';
import {
  AiSecurityError,
  type AiCapability,
  type AiProvider,
  type AiRequestContext,
  type BrokerIntentSummary,
  type PasteGuardDecision,
} from './types';

export const EMBEDDED_MICRO_PROVIDER_ID = 'embedded-micro';

export const EMBEDDED_MICRO_CAPABILITIES: readonly MicroModelCapability[] = [
  'embed',
  'classify_secret',
  'summarize_intent',
] as const;

const EMBEDDING_DIM = 64;

/**
 * Pluggable local inference backend for EmbeddedMicroProvider.
 * All implementations MUST execute 100% on-device with zero outbound network calls.
 */
export interface MicroInferenceBackend {
  readonly id?: string;
  load?(modelPath: string, signal?: AbortSignal): Promise<void>;
  embed(texts: string[], signal?: AbortSignal): Promise<number[][]>;
  classifySecret(
    systemPrompt: string,
    userPayload: string,
    signal?: AbortSignal
  ): Promise<PasteGuardDecision>;
  summarizeIntent(
    systemPrompt: string,
    userPayload: string,
    signal?: AbortSignal
  ): Promise<BrokerIntentSummary>;
  isReady?(): Promise<boolean> | boolean;
  dispose?(): Promise<void> | void;
}

export interface EmbeddedMicroProviderOptions {
  downloader: ModelDownloader;
  manifestEntry?: MicroModelManifestEntry;
  backend?: MicroInferenceBackend;
  /** Optional dynamic enable flag checked on every availability/inference call. */
  isEnabled?: () => boolean;
  /**
   * Testing escape hatch: allow an injected backend whose `isReady()` returns `true`
   * to serve requests even when no bundle file exists on disk. Never bypasses a
   * failed SHA-256 verification when a bundle file is present on disk.
   */
  allowReadyBackendWithoutBundle?: boolean;
}

const SECRET_HEURISTICS: ReadonlyArray<{ type: string; pattern: RegExp }> = [
  { type: 'age_private_key', pattern: /AGE-SECRET-KEY-[0-9A-Z]{20,}/i },
  { type: 'private_key_block', pattern: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { type: 'openai_api_key', pattern: /\bsk-[a-zA-Z0-9_-]{20,}\b/ },
  { type: 'github_token', pattern: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { type: 'aws_access_key', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { type: 'slack_token', pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { type: 'jwt_token', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { type: 'bearer_token', pattern: /\bBearer\s+[A-Za-z0-9._\-+/=]{20,}\b/i },
];

function computeLocalEmbedding(text: string): number[] {
  const vec = new Array<number>(EMBEDDING_DIM).fill(0);
  const normalized = (text || '').toLowerCase().trim();
  if (!normalized) {
    return vec;
  }

  const tokens = normalized.split(/[^a-z0-9]+/).filter(Boolean);
  const features: string[] = [];

  for (const token of tokens) {
    features.push(`w:${token}`);
    if (token.length >= 3) {
      for (let i = 0; i <= token.length - 3; i++) {
        features.push(`g:${token.slice(i, i + 3)}`);
      }
    }
  }
  if (features.length === 0) {
    features.push(`raw:${normalized}`);
  }

  for (const feat of features) {
    const digest = crypto.createHash('sha256').update(feat).digest();
    const bucket = digest.readUInt16BE(0) % EMBEDDING_DIM;
    const sign = (digest[2] & 1) === 0 ? 1 : -1;
    const weight = feat.startsWith('w:') ? 1.0 : 0.35;
    vec[bucket] += sign * weight;
  }

  let normSq = 0;
  for (let i = 0; i < vec.length; i++) {
    normSq += vec[i] * vec[i];
  }
  if (normSq > 0) {
    const inv = 1 / Math.sqrt(normSq);
    for (let i = 0; i < vec.length; i++) {
      vec[i] = vec[i] * inv;
    }
  }
  return vec;
}

function parseJsonPayload(payload: string): Record<string, unknown> | null {
  try {
    const parsed = JSON.parse(payload);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Plain-text payload
  }
  return null;
}

function classifySecretLocal(userPayload: string): PasteGuardDecision {
  const parsed = parseJsonPayload(userPayload);
  const textToInspect =
    typeof parsed?.text === 'string' ? parsed.text : userPayload;
  const targetApp =
    typeof parsed?.targetApp === 'string' && parsed.targetApp.trim()
      ? parsed.targetApp.trim()
      : 'unknown';
  const targetOrigin =
    typeof parsed?.targetOrigin === 'string' && parsed.targetOrigin.trim()
      ? parsed.targetOrigin.trim()
      : undefined;
  const matchedHandles = Array.isArray(parsed?.matchedHandles)
    ? parsed.matchedHandles.filter(
        (h): h is string => typeof h === 'string' && h.startsWith('void://')
      )
    : [];

  const detectedTypes = new Set<string>();
  for (const rule of SECRET_HEURISTICS) {
    if (rule.pattern.test(textToInspect)) {
      detectedTypes.add(rule.type);
    }
  }
  for (const marker of detectTier0Markers(textToInspect)) {
    detectedTypes.add(marker);
  }

  const types = Array.from(detectedTypes);
  if (types.length > 0 || matchedHandles.length > 0) {
    const labelList = types.length > 0 ? types.join(', ') : 'vault secret handle';
    return {
      action: 'warn',
      matchedHandles,
      detectedTypes: types,
      targetApp,
      ...(targetOrigin ? { targetOrigin } : {}),
      reason: `Potential sensitive material detected (${labelList}) before pasting into ${targetApp}.`,
      ...(matchedHandles[0] ? { suggestedReplacement: matchedHandles[0] } : {}),
    };
  }

  return {
    action: 'allow',
    matchedHandles: [],
    detectedTypes: [],
    targetApp,
    ...(targetOrigin ? { targetOrigin } : {}),
    reason: 'No known secret patterns detected on-device.',
  };
}

function summarizeIntentLocal(userPayload: string): BrokerIntentSummary {
  const parsed = parseJsonPayload(userPayload);
  const method =
    typeof parsed?.method === 'string' ? parsed.method.toUpperCase() : 'REQUEST';
  const host = typeof parsed?.host === 'string' ? parsed.host : 'target host';
  const pathStr = typeof parsed?.path === 'string' ? parsed.path : '/';
  const bodySize =
    typeof parsed?.bodySize === 'number' && Number.isFinite(parsed.bodySize)
      ? parsed.bodySize
      : userPayload.length;
  const hostMismatch = Boolean(parsed?.hostMismatch);
  const encodedBody = Boolean(parsed?.largeEncodedBody) || bodySize > 32 * 1024;

  const signals: string[] = [];
  let riskScore = 0;

  const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  if (isMutating) {
    signals.push('mutating_method');
    riskScore += 1;
  } else if (method === 'GET' || method === 'HEAD') {
    signals.push('read_only');
  }

  if (method === 'DELETE' || /\bdelete\b|\bremove\b|\bdestroy\b/i.test(pathStr)) {
    signals.push('destructive_intent');
    riskScore += 2;
  }
  if (hostMismatch || /\bmismatch\b/i.test(userPayload)) {
    signals.push('host_mismatch');
    riskScore += 2;
  }
  if (encodedBody) {
    signals.push('large_encoded_body');
    riskScore += 1;
  }
  if (detectTier0Markers(userPayload).length > 0) {
    signals.push('sensitive_payload_marker');
    riskScore += 2;
  }

  const riskLevel: BrokerIntentSummary['riskLevel'] =
    riskScore >= 3 ? 'high' : riskScore >= 1 ? 'medium' : 'low';

  const summary = parsed
    ? `${method} ${host}${pathStr} (${riskLevel} risk)`
    : `Local intent analysis (${riskLevel} risk, ${signals.length} signal${signals.length === 1 ? '' : 's'})`;

  return {
    summary,
    riskLevel,
    signals,
  };
}

/**
 * Deterministic zero-network on-device fallback adapter used when native ONNX
 * bindings are unavailable (e.g., headless CI or pure-JS runtime builds).
 */
export class DeterministicOnDeviceMicroBackend implements MicroInferenceBackend {
  readonly id = 'deterministic-on-device-adapter';

  async isReady(): Promise<boolean> {
    return true;
  }

  async embed(texts: string[], signal?: AbortSignal): Promise<number[][]> {
    if (signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Embedding request was aborted.');
    }
    return texts.map((text) => computeLocalEmbedding(text));
  }

  async classifySecret(
    _systemPrompt: string,
    userPayload: string,
    signal?: AbortSignal
  ): Promise<PasteGuardDecision> {
    if (signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Secret classification request was aborted.');
    }
    return classifySecretLocal(userPayload);
  }

  async summarizeIntent(
    _systemPrompt: string,
    userPayload: string,
    signal?: AbortSignal
  ): Promise<BrokerIntentSummary> {
    if (signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Intent summary request was aborted.');
    }
    return summarizeIntentLocal(userPayload);
  }
}

/**
 * On-device Embedded Micro-AI Provider (< 100 MB ONNX bundle).
 *
 * Security invariants:
 * - 100% offline execution (zero outbound sockets during load & inference).
 * - Reports unavailable and fails closed unless enabled AND bundle passes SHA-256 verification.
 * - Never exposes raw secret contents in classification reasons or error messages.
 */
export class EmbeddedMicroProvider implements AiProvider {
  readonly id = EMBEDDED_MICRO_PROVIDER_ID;
  readonly kind = 'embedded-micro' as const;
  readonly locality = 'on-device' as const;
  readonly capabilities: AiCapability[] = [...EMBEDDED_MICRO_CAPABILITIES];

  private readonly downloader: ModelDownloader;
  private readonly manifestEntry: MicroModelManifestEntry;
  private readonly backend: MicroInferenceBackend;
  private readonly isEnabledFn?: () => boolean;
  private readonly allowReadyBackendWithoutBundle: boolean;
  private loadedModelPath: string | null = null;

  constructor(options: EmbeddedMicroProviderOptions) {
    this.downloader = options.downloader;
    this.manifestEntry = options.manifestEntry ?? getDefaultMicroModel();
    this.backend = options.backend ?? new DeterministicOnDeviceMicroBackend();
    this.isEnabledFn = options.isEnabled;
    this.allowReadyBackendWithoutBundle = Boolean(options.allowReadyBackendWithoutBundle);
  }

  getManifestEntry(): MicroModelManifestEntry {
    return this.manifestEntry;
  }

  private assertEnabled(): void {
    if (this.isEnabledFn && !this.isEnabledFn()) {
      throw new AiSecurityError(
        'PROVIDER_UNAVAILABLE',
        'Embedded Micro-AI provider is disabled in Settings.'
      );
    }
  }

  private assertCapabilitySupported(capability: AiCapability): void {
    if (!this.capabilities.includes(capability)) {
      throw new AiSecurityError(
        'CAPABILITY_UNSUPPORTED',
        `Embedded Micro-AI provider does not support capability "${capability}".`
      );
    }
  }

  private assertNotAborted(signal?: AbortSignal): void {
    if (signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Embedded Micro-AI request was aborted.');
    }
  }

  private async verifyReadyState(): Promise<{ ready: boolean; bundlePath: string | null }> {
    if (this.isEnabledFn && !this.isEnabledFn()) {
      return { ready: false, bundlePath: null };
    }

    const bundlePath = await this.downloader.getVerifiedBundlePath(this.manifestEntry);
    if (bundlePath) {
      const backendReady = this.backend.isReady ? await this.backend.isReady() : true;
      return { ready: Boolean(backendReady), bundlePath };
    }

    if (this.allowReadyBackendWithoutBundle && this.backend.isReady) {
      const status = await this.downloader.getStatus(this.manifestEntry.id, this.manifestEntry);
      // Never allow an injected backend to mask a corrupt/tampered bundle on disk.
      if (status.state === 'corrupt') {
        return { ready: false, bundlePath: null };
      }
      const backendReady = await this.backend.isReady();
      return { ready: Boolean(backendReady), bundlePath: null };
    }

    return { ready: false, bundlePath: null };
  }

  async isAvailable(): Promise<boolean> {
    try {
      const { ready } = await this.verifyReadyState();
      return ready;
    } catch {
      return false;
    }
  }

  private async ensureReadyAndLoaded(signal?: AbortSignal): Promise<void> {
    this.assertNotAborted(signal);
    this.assertEnabled();

    const { ready, bundlePath } = await this.verifyReadyState();
    if (!ready) {
      const status = await this.downloader.getStatus(this.manifestEntry.id, this.manifestEntry);
      this.loadedModelPath = null;
      const reason =
        status.state === 'corrupt'
          ? 'Embedded Micro-AI bundle failed SHA-256 integrity verification.'
          : 'Embedded Micro-AI bundle is not installed or unavailable.';
      throw new AiSecurityError('PROVIDER_UNAVAILABLE', reason);
    }

    if (bundlePath && this.backend.load && this.loadedModelPath !== bundlePath) {
      await this.backend.load(bundlePath, signal);
      this.loadedModelPath = bundlePath;
    }
  }

  async embed(texts: string[], ctx: AiRequestContext): Promise<number[][]> {
    this.assertCapabilitySupported(ctx.capability);
    if (ctx.capability !== 'embed') {
      throw new AiSecurityError(
        'CAPABILITY_UNSUPPORTED',
        `embed() requires capability "embed", received "${ctx.capability}".`
      );
    }
    if (!Array.isArray(texts)) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'embed texts must be an array of strings.');
    }
    await this.ensureReadyAndLoaded(ctx.signal);
    this.assertNotAborted(ctx.signal);
    return this.backend.embed(texts, ctx.signal);
  }

  async completeStructured<T>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: AiRequestContext
  ): Promise<T> {
    this.assertCapabilitySupported(ctx.capability);
    if (typeof systemPrompt !== 'string' || typeof userPayload !== 'string' || !schemaId?.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Invalid structured completion parameters.');
    }
    await this.ensureReadyAndLoaded(ctx.signal);
    this.assertNotAborted(ctx.signal);

    if (ctx.capability === 'classify_secret') {
      return (await this.backend.classifySecret(systemPrompt, userPayload, ctx.signal)) as T;
    }
    if (ctx.capability === 'summarize_intent') {
      return (await this.backend.summarizeIntent(systemPrompt, userPayload, ctx.signal)) as T;
    }

    throw new AiSecurityError(
      'CAPABILITY_UNSUPPORTED',
      `Embedded Micro-AI does not support structured completion for capability "${ctx.capability}".`
    );
  }

  async *streamText(
    systemPrompt: string,
    userPayload: string,
    ctx: AiRequestContext
  ): AsyncIterable<string> {
    this.assertCapabilitySupported(ctx.capability);
    await this.ensureReadyAndLoaded(ctx.signal);
    this.assertNotAborted(ctx.signal);

    if (ctx.capability === 'summarize_intent') {
      const result = await this.backend.summarizeIntent(systemPrompt, userPayload, ctx.signal);
      yield result.summary;
      return;
    }
    if (ctx.capability === 'classify_secret') {
      const result = await this.backend.classifySecret(systemPrompt, userPayload, ctx.signal);
      yield result.reason;
      return;
    }

    throw new AiSecurityError(
      'CAPABILITY_UNSUPPORTED',
      `Embedded Micro-AI does not support text streaming for capability "${ctx.capability}".`
    );
  }

  async dispose(): Promise<void> {
    this.loadedModelPath = null;
    await this.backend.dispose?.();
  }
}
