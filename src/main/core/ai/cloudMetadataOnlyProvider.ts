import { detectTier0Markers, scrubForCloud } from './scrubber';
import type { CloudKeyStore } from './cloudKeyStore';
import type { ActiveSecretsSupplier } from './orchestrator';
import {
  AiSecurityError,
  type AiCapability,
  type AiProvider,
  type AiRequestContext,
  type CloudMetadataConfig,
} from './types';

export const CLOUD_METADATA_PROVIDER_ID = 'cloud-metadata';
export const DEFAULT_CLOUD_BASE_URL = 'https://api.openai.com/v1';
export const DEFAULT_CLOUD_MODEL = 'gpt-4o-mini';

export const CLOUD_METADATA_CAPABILITIES: readonly AiCapability[] = [
  'draft_policy',
  'briefing_digest',
] as const;

const CAPABILITY_SET = new Set<AiCapability>(CLOUD_METADATA_CAPABILITIES);
const CONTROL_OR_WHITESPACE = /[\s\0\r\n]/;
const DEFAULT_REQUEST_TIMEOUT_MS = 60_000;

function stripTrailingSlashes(value: string): string {
  return value.replace(/\/+$/, '');
}

function hasEmbeddedAuthorityCredentials(rawUrl: string): boolean {
  const schemeEnd = rawUrl.indexOf('://');
  if (schemeEnd === -1) return false;
  const rest = rawUrl.slice(schemeEnd + 3);
  const pathStart = rest.search(/[/?#]/);
  const authority = pathStart === -1 ? rest : rest.slice(0, pathStart);
  return authority.includes('@');
}

/**
 * Strictly validates that a cloud metadata AI endpoint uses HTTPS with no
 * embedded credentials. Rejects `http://` and all other schemes.
 */
export function assertHttpsCloudBaseUrl(rawUrl: string): URL {
  if (typeof rawUrl !== 'string') {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Cloud AI base URL must be a string.');
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || CONTROL_OR_WHITESPACE.test(trimmed)) {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Cloud AI base URL is empty or malformed.');
  }
  if (hasEmbeddedAuthorityCredentials(trimmed)) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Cloud AI base URL must not include embedded credentials.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AiSecurityError('INVALID_PAYLOAD', `Invalid cloud AI base URL: "${trimmed}".`);
  }

  if (parsed.protocol !== 'https:') {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      `Cloud AI endpoints strictly require https:// (rejected "${parsed.protocol}").`
    );
  }

  if (parsed.username || parsed.password) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Cloud AI base URL must not include embedded credentials.'
    );
  }

  return parsed;
}

function buildChatCompletionsUrl(baseUrl: string): string {
  const parsed = assertHttpsCloudBaseUrl(baseUrl);
  const clean = stripTrailingSlashes(parsed.toString());
  const full = clean.endsWith('/v1')
    ? `${clean}/chat/completions`
    : `${clean}/v1/chat/completions`;
  assertHttpsCloudBaseUrl(full);
  return full;
}

function assertResponseHttps(response: Response): void {
  if (
    response.type === 'opaqueredirect' ||
    (response.status >= 300 && response.status < 400)
  ) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Blocked redirect from cloud metadata AI endpoint.'
    );
  }
  if (response.url) {
    assertHttpsCloudBaseUrl(response.url);
  }
}

function createCombinedAbortSignal(
  externalSignal: AbortSignal | undefined,
  timeoutMs: number
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  if (timeoutMs > 0) {
    timer = setTimeout(() => controller.abort(), timeoutMs);
    if (typeof (timer as { unref?: () => void }).unref === 'function') {
      (timer as { unref: () => void }).unref();
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      if (timer !== undefined) clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    },
  };
}

function isAbortError(err: unknown, externalSignal?: AbortSignal): boolean {
  if (externalSignal?.aborted) return true;
  if (err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError') {
    return true;
  }
  return false;
}

function parseJsonResponseText<T>(raw: string): T {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Cloud AI returned an empty JSON response.');
  }
  const fenceMatch = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  const candidate = fenceMatch ? fenceMatch[1].trim() : trimmed;
  try {
    return JSON.parse(candidate) as T;
  } catch {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Cloud AI returned invalid JSON for structured output.'
    );
  }
}

export interface CloudMetadataOnlyProviderOptions {
  keyStore: CloudKeyStore;
  /** Key slot id in CloudKeyStore (defaults to 'cloud-metadata'). */
  keyId?: string;
  baseUrl?: string;
  model?: string;
  getConfig?: () => CloudMetadataConfig | undefined;
  activeSecretsSupplier?: ActiveSecretsSupplier;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

/**
 * Defense-in-depth Tier-2 sanitized cloud metadata AI provider.
 *
 * Security invariants enforced independently of AiOrchestrator:
 * - Hard-rejects Tier 1 requests (`CLOUD_FORBIDDEN_FOR_TIER_1`) and non-Tier-2 data.
 * - Requires `ctx.allowCloud === true` and capability in `['draft_policy', 'briefing_digest']`.
 * - Rejects any payload containing Tier-0 markers (`detectTier0Markers`).
 * - Deterministically runs `scrubForCloud` on systemPrompt and userPayload before fetch.
 * - Strictly requires `https://` endpoints (rejects `http://`) and blocks redirects.
 * - Reads API keys strictly from main-process `CloudKeyStore` (never from config.json).
 */
export class CloudMetadataOnlyProvider implements AiProvider {
  readonly id = CLOUD_METADATA_PROVIDER_ID;
  readonly kind = 'cloud-metadata' as const;
  readonly locality = 'cloud' as const;
  readonly capabilities: AiCapability[] = [...CLOUD_METADATA_CAPABILITIES];

  private readonly keyStore: CloudKeyStore;
  private readonly keyId: string;
  private readonly defaultBaseUrl: string;
  private readonly defaultModel: string;
  private readonly getConfigFn?: () => CloudMetadataConfig | undefined;
  private readonly activeSecretsSupplier?: ActiveSecretsSupplier;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;

  constructor(options: CloudMetadataOnlyProviderOptions) {
    this.keyStore = options.keyStore;
    this.keyId = options.keyId ?? CLOUD_METADATA_PROVIDER_ID;
    this.defaultBaseUrl = options.baseUrl ?? DEFAULT_CLOUD_BASE_URL;
    this.defaultModel = options.model ?? DEFAULT_CLOUD_MODEL;
    this.getConfigFn = options.getConfig;
    this.activeSecretsSupplier = options.activeSecretsSupplier;
    this.fetchFn = options.fetchFn ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  }

  private getEffectiveBaseUrl(): string {
    const cfg = this.getConfigFn?.();
    const providerVal = cfg?.provider?.trim();
    if (providerVal && /^https?:\/\//i.test(providerVal)) {
      return providerVal;
    }
    return this.defaultBaseUrl;
  }

  private getEffectiveModel(): string {
    return this.getConfigFn?.()?.model?.trim() || this.defaultModel;
  }

  private assertRequestAllowed(ctx: AiRequestContext): void {
    if (ctx.signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Cloud AI request was aborted.');
    }
    if (!ctx || typeof ctx !== 'object') {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Missing AI request context.');
    }
    if (ctx.tier === 1) {
      throw new AiSecurityError(
        'CLOUD_FORBIDDEN_FOR_TIER_1',
        'CloudMetadataOnlyProvider strictly forbids Tier-1 data.'
      );
    }
    if (ctx.tier !== 2) {
      throw new AiSecurityError(
        'TIER_0_FORBIDDEN',
        `CloudMetadataOnlyProvider rejected forbidden data tier: ${String((ctx as { tier?: unknown }).tier)}.`
      );
    }
    if (!CAPABILITY_SET.has(ctx.capability)) {
      throw new AiSecurityError(
        'CAPABILITY_UNSUPPORTED',
        `CloudMetadataOnlyProvider does not support capability "${ctx.capability}".`
      );
    }
    if (!ctx.allowCloud) {
      throw new AiSecurityError(
        'CLOUD_NOT_OPTED_IN',
        'CloudMetadataOnlyProvider requires explicit allowCloud=true.'
      );
    }
  }

  private async sanitizeTextForEgress(text: string): Promise<string> {
    const markers = detectTier0Markers(text);
    if (markers.length > 0) {
      throw new AiSecurityError(
        'TIER_0_FORBIDDEN',
        `Blocked cloud request containing Tier-0 material markers: ${markers.join(', ')}.`
      );
    }
    const secrets = this.activeSecretsSupplier ? await this.activeSecretsSupplier() : [];
    return scrubForCloud(text, secrets).text;
  }

  private getValidatedEndpointAndKey(): { url: string; apiKey: string } {
    const url = buildChatCompletionsUrl(this.getEffectiveBaseUrl());
    const apiKey = this.keyStore.getKey(this.keyId);
    if (!apiKey) {
      throw new AiSecurityError(
        'PROVIDER_UNAVAILABLE',
        'No cloud metadata AI API key is configured in secure storage.'
      );
    }
    return { url, apiKey };
  }

  async isAvailable(): Promise<boolean> {
    try {
      assertHttpsCloudBaseUrl(this.getEffectiveBaseUrl());
      return this.keyStore.hasKey(this.keyId);
    } catch {
      return false;
    }
  }

  async embed(_texts: string[], ctx: AiRequestContext): Promise<number[][]> {
    this.assertRequestAllowed(ctx);
    throw new AiSecurityError(
      'CAPABILITY_UNSUPPORTED',
      'CloudMetadataOnlyProvider does not support embeddings (Tier-1 local only).'
    );
  }

  async completeStructured<T>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: AiRequestContext
  ): Promise<T> {
    this.assertRequestAllowed(ctx);
    if (typeof systemPrompt !== 'string' || typeof userPayload !== 'string' || !schemaId?.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Invalid completeStructured parameters.');
    }

    const safeSystem = await this.sanitizeTextForEgress(systemPrompt);
    const safeUser = await this.sanitizeTextForEgress(userPayload);
    const { url, apiKey } = this.getValidatedEndpointAndKey();

    const { signal, cleanup } = createCombinedAbortSignal(ctx.signal, this.timeoutMs);
    try {
      const response = await this.fetchFn(url, {
        method: 'POST',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model: this.getEffectiveModel(),
          temperature: 0,
          stream: false,
          response_format: { type: 'json_object' },
          messages: [
            {
              role: 'system',
              content: `${safeSystem}\n\nRespond strictly with valid JSON matching schema "${schemaId}".`,
            },
            { role: 'user', content: safeUser },
          ],
        }),
        signal,
      });
      assertResponseHttps(response);

      if (!response.ok) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Cloud AI request failed with HTTP ${response.status}.`
        );
      }

      const data = (await response.json()) as {
        choices?: Array<{ message?: { content?: unknown } }>;
      };
      const content = data.choices?.[0]?.message?.content;
      if (typeof content !== 'string') {
        throw new AiSecurityError(
          'INVALID_PAYLOAD',
          'Cloud AI structured response missing message content.'
        );
      }
      return parseJsonResponseText<T>(content);
    } catch (err) {
      if (err instanceof AiSecurityError) throw err;
      if (isAbortError(err, ctx.signal)) {
        throw new AiSecurityError('ABORTED', 'Cloud AI request was aborted.');
      }
      throw new AiSecurityError(
        'PROVIDER_UNAVAILABLE',
        `Cloud AI request failed: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      cleanup();
    }
  }

  async *streamText(
    systemPrompt: string,
    userPayload: string,
    ctx: AiRequestContext
  ): AsyncIterable<string> {
    this.assertRequestAllowed(ctx);
    if (typeof systemPrompt !== 'string' || typeof userPayload !== 'string') {
      throw new AiSecurityError('INVALID_PAYLOAD', 'Invalid streamText parameters.');
    }

    const safeSystem = await this.sanitizeTextForEgress(systemPrompt);
    const safeUser = await this.sanitizeTextForEgress(userPayload);
    const { url, apiKey } = this.getValidatedEndpointAndKey();

    const { signal, cleanup } = createCombinedAbortSignal(ctx.signal, this.timeoutMs);
    try {
      let response: Response;
      try {
        response = await this.fetchFn(url, {
          method: 'POST',
          redirect: 'error',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${apiKey}`,
          },
          body: JSON.stringify({
            model: this.getEffectiveModel(),
            stream: true,
            messages: [
              { role: 'system', content: safeSystem },
              { role: 'user', content: safeUser },
            ],
          }),
          signal,
        });
        assertResponseHttps(response);
      } catch (err) {
        if (err instanceof AiSecurityError) throw err;
        if (isAbortError(err, ctx.signal)) {
          throw new AiSecurityError('ABORTED', 'Cloud AI stream was aborted.');
        }
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Cloud AI stream request failed: ${err instanceof Error ? err.message : String(err)}`
        );
      }

      if (!response.ok) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Cloud AI stream failed with HTTP ${response.status}.`
        );
      }

      const parseSseLine = (line: string): { chunk?: string; done?: boolean } => {
        const trimmed = line.trim();
        if (!trimmed || !trimmed.startsWith('data:')) return {};
        const payload = trimmed.slice(5).trim();
        if (!payload || payload === '[DONE]') {
          return { done: payload === '[DONE]' };
        }
        try {
          const parsed = JSON.parse(payload) as {
            choices?: Array<{ delta?: { content?: string } }>;
          };
          const text = parsed.choices?.[0]?.delta?.content;
          return { chunk: typeof text === 'string' && text ? text : undefined };
        } catch {
          return {};
        }
      };

      if (!response.body) {
        const text = await response.text();
        for (const line of text.split(/\r?\n/)) {
          if (ctx.signal?.aborted) {
            throw new AiSecurityError('ABORTED', 'Cloud AI stream was aborted.');
          }
          const parsed = parseSseLine(line);
          if (parsed.chunk) yield parsed.chunk;
          if (parsed.done) break;
        }
        return;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let streamDone = false;

      try {
        while (!streamDone) {
          if (ctx.signal?.aborted) {
            await reader.cancel().catch(() => {});
            throw new AiSecurityError('ABORTED', 'Cloud AI stream was aborted.');
          }
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split(/\r?\n/);
          buffer = lines.pop() ?? '';
          for (const line of lines) {
            if (ctx.signal?.aborted) {
              await reader.cancel().catch(() => {});
              throw new AiSecurityError('ABORTED', 'Cloud AI stream was aborted.');
            }
            const parsed = parseSseLine(line);
            if (parsed.chunk) yield parsed.chunk;
            if (parsed.done) {
              streamDone = true;
              break;
            }
          }
        }
        if (!streamDone && buffer.trim()) {
          const parsed = parseSseLine(buffer);
          if (parsed.chunk) yield parsed.chunk;
        }
      } catch (err) {
        if (err instanceof AiSecurityError) throw err;
        if (isAbortError(err, ctx.signal)) {
          throw new AiSecurityError('ABORTED', 'Cloud AI stream was aborted.');
        }
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Cloud AI stream interrupted: ${err instanceof Error ? err.message : String(err)}`
        );
      } finally {
        reader.releaseLock();
      }
    } finally {
      cleanup();
    }
  }
}
