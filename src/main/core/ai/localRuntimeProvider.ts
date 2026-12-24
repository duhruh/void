import {
  ALL_AI_CAPABILITIES,
  AiSecurityError,
  type AiCapability,
  type AiProvider,
  type AiRequestContext,
  type LocalRuntimeConfig,
  type LocalRuntimeKind,
} from './types';

export const LOCAL_RUNTIME_PROVIDER_ID = 'local-runtime';

export type DetectedLocalRuntimeKind = Exclude<LocalRuntimeKind, 'auto'>;

export interface DetectedLocalRuntime {
  kind: DetectedLocalRuntimeKind;
  label: string;
  baseUrl: string;
  endpoint: string;
  available: boolean;
  models: string[];
  error?: string;
}

export const DEFAULT_LOCAL_RUNTIME_ENDPOINTS: Record<
  Exclude<DetectedLocalRuntimeKind, 'os-npu'>,
  string
> = {
  ollama: 'http://127.0.0.1:11434',
  'lm-studio': 'http://127.0.0.1:1234',
  'llama-cpp': 'http://127.0.0.1:8080',
};

const DEFAULT_PROBE_TIMEOUT_MS = 1500;
const DEFAULT_REQUEST_TIMEOUT_MS = 60_000;
const CONTROL_OR_WHITESPACE = /[\s\0\r\n]/;
const ALLOWED_LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

function stripTrailingSlashes(value: string): string {
  return value.replace(/\/+$/, '');
}

function normalizeHostname(hostname: string): string {
  const lower = hostname.toLowerCase();
  if (lower.startsWith('[') && lower.endsWith(']')) {
    return lower.slice(1, -1);
  }
  return lower;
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
 * Strictly validates that a local AI runtime base URL resolves to an explicit
 * loopback host (`127.0.0.1`, `::1`, or `localhost`) over `http:` or `https:`
 * with no embedded credentials.
 *
 * Rejects `0.0.0.0`, LAN IPs (`192.168.*`, `10.*`, etc.), remote hostnames,
 * non-HTTP schemes, credentials, and whitespace/control characters.
 */
export function assertLoopbackBaseUrl(rawUrl: string): URL {
  if (typeof rawUrl !== 'string') {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Local runtime URL must be a string.');
  }
  const trimmed = rawUrl.trim();
  if (!trimmed || CONTROL_OR_WHITESPACE.test(trimmed)) {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Local runtime URL is empty or malformed.');
  }
  if (hasEmbeddedAuthorityCredentials(trimmed)) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Local runtime URL must not include embedded credentials.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AiSecurityError('INVALID_PAYLOAD', `Invalid local runtime URL: "${trimmed}".`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      `Local runtime URL must use http:// or https:// (got "${parsed.protocol}").`
    );
  }

  if (parsed.username || parsed.password) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Local runtime URL must not include embedded credentials.'
    );
  }

  const host = normalizeHostname(parsed.hostname);
  if (!ALLOWED_LOOPBACK_HOSTS.has(host)) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      `Local runtime URL must target a loopback host (127.0.0.1, ::1, or localhost); rejected "${parsed.hostname}".`
    );
  }

  return parsed;
}

function buildLoopbackEndpointUrl(baseUrl: string, suffixPath: string): string {
  const parsed = assertLoopbackBaseUrl(baseUrl);
  const cleanBase = stripTrailingSlashes(parsed.toString());
  const cleanSuffix = suffixPath.startsWith('/') ? suffixPath : `/${suffixPath}`;
  const full = `${cleanBase}${cleanSuffix}`;
  // Re-assert after concatenation to guarantee no scheme/host mutation.
  assertLoopbackBaseUrl(full);
  return full;
}

function assertResponseDidNotEscapeLoopback(response: Response): void {
  if (
    response.type === 'opaqueredirect' ||
    (response.status >= 300 && response.status < 400)
  ) {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Blocked redirect from local AI runtime endpoint.'
    );
  }
  if (response.url) {
    assertLoopbackBaseUrl(response.url);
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
    timer = setTimeout(() => {
      controller.abort();
    }, timeoutMs);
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

function extractModelIdsFromOllama(payload: unknown): string[] {
  if (!payload || typeof payload !== 'object') return [];
  const models = (payload as { models?: unknown }).models;
  if (!Array.isArray(models)) return [];
  const ids: string[] = [];
  for (const item of models) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as { name?: unknown; model?: unknown };
    const id =
      typeof obj.name === 'string' && obj.name.trim()
        ? obj.name.trim()
        : typeof obj.model === 'string' && obj.model.trim()
        ? obj.model.trim()
        : '';
    if (id) ids.push(id);
  }
  return ids;
}

function extractModelIdsFromOpenAi(payload: unknown): string[] {
  if (!payload || typeof payload !== 'object') return [];
  const data = (payload as { data?: unknown }).data;
  if (!Array.isArray(data)) return [];
  const ids: string[] = [];
  for (const item of data) {
    if (!item || typeof item !== 'object') continue;
    const id = (item as { id?: unknown }).id;
    if (typeof id === 'string' && id.trim()) {
      ids.push(id.trim());
    }
  }
  return ids;
}

function parseJsonResponseText<T>(raw: string): T {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new AiSecurityError('INVALID_PAYLOAD', 'Local runtime returned an empty JSON response.');
  }
  const fenceMatch = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  const candidate = fenceMatch ? fenceMatch[1].trim() : trimmed;
  try {
    return JSON.parse(candidate) as T;
  } catch {
    throw new AiSecurityError(
      'INVALID_PAYLOAD',
      'Local runtime returned invalid JSON for structured output.'
    );
  }
}

export interface DetectLocalRuntimesOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  osNpuProbe?: () => Promise<DetectedLocalRuntime>;
}

export async function defaultOsNpuProbe(): Promise<DetectedLocalRuntime> {
  const platform = typeof process !== 'undefined' ? process.platform : 'unknown';
  const label =
    platform === 'darwin'
      ? 'Apple Foundation Models (OS NPU)'
      : platform === 'win32'
      ? 'Windows Foundry Local (OS NPU)'
      : 'OS NPU Runtime';
  return {
    kind: 'os-npu',
    label,
    baseUrl: '',
    endpoint: 'os-npu://native',
    available: false,
    models: [],
    error: 'Native OS NPU runtime probe is not available on this host.',
  };
}

async function probeLoopbackRuntime(
  kind: Exclude<DetectedLocalRuntimeKind, 'os-npu'>,
  label: string,
  baseUrl: string,
  probePath: string,
  parseModels: (payload: unknown) => string[],
  fetchFn: typeof fetch,
  timeoutMs: number
): Promise<DetectedLocalRuntime> {
  const endpoint = buildLoopbackEndpointUrl(baseUrl, probePath);
  const { signal, cleanup } = createCombinedAbortSignal(undefined, timeoutMs);
  try {
    const response = await fetchFn(endpoint, {
      method: 'GET',
      redirect: 'error',
      signal,
    });
    assertResponseDidNotEscapeLoopback(response);
    if (!response.ok) {
      return {
        kind,
        label,
        baseUrl,
        endpoint,
        available: false,
        models: [],
        error: `HTTP ${response.status}`,
      };
    }
    const payload = await response.json().catch(() => ({}));
    return {
      kind,
      label,
      baseUrl,
      endpoint,
      available: true,
      models: parseModels(payload),
    };
  } catch (err) {
    return {
      kind,
      label,
      baseUrl,
      endpoint,
      available: false,
      models: [],
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    cleanup();
  }
}

/**
 * Probes loopback local AI runtimes (Ollama, LM Studio, llama.cpp server)
 * and invokes the non-throwing OS NPU placeholder probe interface.
 */
export async function detectLocalRuntimes(
  options: DetectLocalRuntimesOptions = {}
): Promise<DetectedLocalRuntime[]> {
  const fetchFn = options.fetchFn ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const osNpuProbe = options.osNpuProbe ?? defaultOsNpuProbe;

  const npuPromise = Promise.resolve()
    .then(() => osNpuProbe())
    .catch((err): DetectedLocalRuntime => ({
      kind: 'os-npu',
      label: 'OS NPU Runtime',
      baseUrl: '',
      endpoint: 'os-npu://native',
      available: false,
      models: [],
      error: err instanceof Error ? err.message : String(err),
    }));

  return Promise.all([
    probeLoopbackRuntime(
      'ollama',
      'Ollama',
      DEFAULT_LOCAL_RUNTIME_ENDPOINTS.ollama,
      '/api/tags',
      extractModelIdsFromOllama,
      fetchFn,
      timeoutMs
    ),
    probeLoopbackRuntime(
      'lm-studio',
      'LM Studio',
      DEFAULT_LOCAL_RUNTIME_ENDPOINTS['lm-studio'],
      '/v1/models',
      extractModelIdsFromOpenAi,
      fetchFn,
      timeoutMs
    ),
    probeLoopbackRuntime(
      'llama-cpp',
      'llama.cpp Server',
      DEFAULT_LOCAL_RUNTIME_ENDPOINTS['llama-cpp'],
      '/v1/models',
      extractModelIdsFromOpenAi,
      fetchFn,
      timeoutMs
    ),
    npuPromise,
  ]);
}

export interface LocalRuntimeProviderOptions {
  config?: LocalRuntimeConfig;
  getConfig?: () => LocalRuntimeConfig | undefined;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  probeTimeoutMs?: number;
  osNpuProbe?: () => Promise<DetectedLocalRuntime>;
}

interface ResolvedTarget {
  kind: DetectedLocalRuntimeKind;
  baseUrl: string;
  model: string;
}

function defaultModelForKind(kind: DetectedLocalRuntimeKind): string {
  switch (kind) {
    case 'ollama':
      return 'llama3.2';
    case 'lm-studio':
    case 'llama-cpp':
    case 'os-npu':
      return 'local-model';
  }
}

/**
 * On-device AI provider backed by loopback runtimes (Ollama, LM Studio, llama.cpp server)
 * and extensible OS NPU probing. Enforces strict loopback-only URL validation and
 * blocks redirects escaping loopback.
 */
export class LocalRuntimeProvider implements AiProvider {
  readonly id = LOCAL_RUNTIME_PROVIDER_ID;
  readonly kind = 'local-runtime' as const;
  readonly locality = 'on-device' as const;
  readonly capabilities: AiCapability[] = [...ALL_AI_CAPABILITIES];

  private staticConfig: LocalRuntimeConfig;
  private readonly getConfigFn?: () => LocalRuntimeConfig | undefined;
  private readonly fetchFn: typeof fetch;
  private readonly timeoutMs: number;
  private readonly probeTimeoutMs: number;
  private readonly osNpuProbe?: () => Promise<DetectedLocalRuntime>;

  constructor(options: LocalRuntimeProviderOptions = {}) {
    this.staticConfig = options.config ? { ...options.config } : { kind: 'auto' };
    this.getConfigFn = options.getConfig;
    this.fetchFn = options.fetchFn ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.probeTimeoutMs = options.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
    this.osNpuProbe = options.osNpuProbe;
  }

  updateConfig(config: LocalRuntimeConfig): void {
    this.staticConfig = { ...config };
  }

  private getEffectiveConfig(): LocalRuntimeConfig {
    return this.getConfigFn?.() ?? this.staticConfig;
  }

  private async resolveTarget(): Promise<ResolvedTarget> {
    const cfg = this.getEffectiveConfig();
    const configuredKind = cfg.kind ?? 'auto';

    if (cfg.baseUrl) {
      // Strictly validate configured URL before any network call.
      const parsed = assertLoopbackBaseUrl(cfg.baseUrl);
      const cleanBase = stripTrailingSlashes(parsed.toString());
      const resolvedKind: DetectedLocalRuntimeKind =
        configuredKind === 'auto'
          ? parsed.port === '11434'
            ? 'ollama'
            : parsed.port === '1234'
            ? 'lm-studio'
            : 'llama-cpp'
          : configuredKind;
      return {
        kind: resolvedKind,
        baseUrl: cleanBase,
        model: cfg.model?.trim() || defaultModelForKind(resolvedKind),
      };
    }

    if (configuredKind === 'auto') {
      const detected = await detectLocalRuntimes({
        fetchFn: this.fetchFn,
        timeoutMs: this.probeTimeoutMs,
        osNpuProbe: this.osNpuProbe,
      });
      const first = detected.find((rt) => rt.available && rt.baseUrl);
      if (!first) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          'No local AI runtime detected on loopback (Ollama, LM Studio, llama.cpp).'
        );
      }
      assertLoopbackBaseUrl(first.baseUrl);
      return {
        kind: first.kind,
        baseUrl: stripTrailingSlashes(first.baseUrl),
        model: cfg.model?.trim() || first.models[0] || defaultModelForKind(first.kind),
      };
    }

    if (configuredKind === 'os-npu') {
      const probe = await (this.osNpuProbe ?? defaultOsNpuProbe)();
      if (!probe.available || !probe.baseUrl) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          probe.error || 'OS NPU runtime is not available.'
        );
      }
      assertLoopbackBaseUrl(probe.baseUrl);
      return {
        kind: 'os-npu',
        baseUrl: stripTrailingSlashes(probe.baseUrl),
        model: cfg.model?.trim() || probe.models[0] || defaultModelForKind('os-npu'),
      };
    }

    const baseUrl = DEFAULT_LOCAL_RUNTIME_ENDPOINTS[configuredKind];
    assertLoopbackBaseUrl(baseUrl);
    return {
      kind: configuredKind,
      baseUrl,
      model: cfg.model?.trim() || defaultModelForKind(configuredKind),
    };
  }

  private async fetchLoopback(
    baseUrl: string,
    suffixPath: string,
    init: RequestInit,
    externalSignal?: AbortSignal
  ): Promise<{ response: Response; cleanup: () => void }> {
    const url = buildLoopbackEndpointUrl(baseUrl, suffixPath);
    const { signal, cleanup } = createCombinedAbortSignal(externalSignal, this.timeoutMs);
    try {
      const response = await this.fetchFn(url, {
        ...init,
        redirect: 'error',
        signal,
      });
      assertResponseDidNotEscapeLoopback(response);
      return { response, cleanup };
    } catch (err) {
      cleanup();
      if (err instanceof AiSecurityError) throw err;
      if (isAbortError(err, externalSignal)) {
        throw new AiSecurityError('ABORTED', 'Local AI runtime request was aborted.');
      }
      throw new AiSecurityError(
        'PROVIDER_UNAVAILABLE',
        `Local AI runtime request failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  async isAvailable(): Promise<boolean> {
    try {
      const cfg = this.getEffectiveConfig();
      if (cfg.baseUrl) {
        assertLoopbackBaseUrl(cfg.baseUrl);
        const target = await this.resolveTarget();
        const probePath = target.kind === 'ollama' ? '/api/tags' : '/v1/models';
        const { response, cleanup } = await this.fetchLoopback(
          target.baseUrl,
          probePath,
          { method: 'GET' }
        );
        cleanup();
        return response.ok;
      }

      if (cfg.kind === 'auto' || !cfg.kind) {
        const detected = await detectLocalRuntimes({
          fetchFn: this.fetchFn,
          timeoutMs: this.probeTimeoutMs,
          osNpuProbe: this.osNpuProbe,
        });
        return detected.some((rt) => rt.available);
      }

      if (cfg.kind === 'os-npu') {
        const probe = await (this.osNpuProbe ?? defaultOsNpuProbe)();
        return probe.available;
      }

      const target = await this.resolveTarget();
      const probePath = target.kind === 'ollama' ? '/api/tags' : '/v1/models';
      const { response, cleanup } = await this.fetchLoopback(
        target.baseUrl,
        probePath,
        { method: 'GET' }
      );
      cleanup();
      return response.ok;
    } catch {
      return false;
    }
  }

  async embed(texts: string[], ctx: AiRequestContext): Promise<number[][]> {
    if (ctx.signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Local AI request was aborted.');
    }
    if (!Array.isArray(texts)) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'embed texts must be an array of strings.');
    }
    if (texts.length === 0) return [];

    const target = await this.resolveTarget();
    const isOllama = target.kind === 'ollama';
    const path = isOllama ? '/api/embed' : '/v1/embeddings';
    const body = JSON.stringify({ model: target.model, input: texts });

    const { response, cleanup } = await this.fetchLoopback(
      target.baseUrl,
      path,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      },
      ctx.signal
    );

    try {
      if (!response.ok) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Local runtime embed failed with HTTP ${response.status}.`
        );
      }
      const data = (await response.json()) as Record<string, unknown>;
      if (isOllama) {
        if (Array.isArray(data.embeddings)) {
          return data.embeddings as number[][];
        }
        if (Array.isArray(data.embedding)) {
          return [data.embedding as number[]];
        }
        throw new AiSecurityError('INVALID_PAYLOAD', 'Ollama embed response missing embeddings.');
      }

      if (!Array.isArray(data.data)) {
        throw new AiSecurityError('INVALID_PAYLOAD', 'Embedding response missing data array.');
      }
      const sorted = [...data.data].sort((a, b) => {
        const ai = typeof (a as { index?: number }).index === 'number' ? (a as { index: number }).index : 0;
        const bi = typeof (b as { index?: number }).index === 'number' ? (b as { index: number }).index : 0;
        return ai - bi;
      });
      return sorted.map((item) => {
        const vec = (item as { embedding?: unknown }).embedding;
        if (!Array.isArray(vec)) {
          throw new AiSecurityError('INVALID_PAYLOAD', 'Embedding entry missing vector array.');
        }
        return vec as number[];
      });
    } catch (err) {
      if (err instanceof AiSecurityError) throw err;
      if (isAbortError(err, ctx.signal)) {
        throw new AiSecurityError('ABORTED', 'Local AI embed request was aborted.');
      }
      throw new AiSecurityError(
        'INVALID_PAYLOAD',
        `Failed to parse local embed response: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      cleanup();
    }
  }

  async completeStructured<T>(
    systemPrompt: string,
    userPayload: string,
    schemaId: string,
    ctx: AiRequestContext
  ): Promise<T> {
    if (ctx.signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Local AI request was aborted.');
    }
    if (!schemaId || !schemaId.trim()) {
      throw new AiSecurityError('INVALID_PAYLOAD', 'schemaId must be non-empty.');
    }

    const target = await this.resolveTarget();
    const isOllama = target.kind === 'ollama';
    const path = isOllama ? '/api/chat' : '/v1/chat/completions';
    const messages = [
      { role: 'system', content: `${systemPrompt}\n\nRespond strictly with valid JSON for schema "${schemaId}".` },
      { role: 'user', content: userPayload },
    ];
    const body = JSON.stringify(
      isOllama
        ? {
            model: target.model,
            messages,
            stream: false,
            format: 'json',
            options: { temperature: 0 },
          }
        : {
            model: target.model,
            messages,
            stream: false,
            temperature: 0,
            response_format: { type: 'json_object' },
          }
    );

    const { response, cleanup } = await this.fetchLoopback(
      target.baseUrl,
      path,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      },
      ctx.signal
    );

    try {
      if (!response.ok) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Local runtime completion failed with HTTP ${response.status}.`
        );
      }
      const data = (await response.json()) as Record<string, unknown>;
      const content = isOllama
        ? ((data.message as { content?: unknown } | undefined)?.content ?? data.response)
        : (
            (data.choices as Array<{ message?: { content?: unknown } }> | undefined)?.[0]
              ?.message?.content
          );

      if (typeof content !== 'string') {
        throw new AiSecurityError(
          'INVALID_PAYLOAD',
          'Local runtime structured response missing text content.'
        );
      }
      return parseJsonResponseText<T>(content);
    } catch (err) {
      if (err instanceof AiSecurityError) throw err;
      if (isAbortError(err, ctx.signal)) {
        throw new AiSecurityError('ABORTED', 'Local AI completion request was aborted.');
      }
      throw new AiSecurityError(
        'INVALID_PAYLOAD',
        `Failed to parse local structured response: ${err instanceof Error ? err.message : String(err)}`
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
    if (ctx.signal?.aborted) {
      throw new AiSecurityError('ABORTED', 'Local AI request was aborted.');
    }

    const target = await this.resolveTarget();
    const isOllama = target.kind === 'ollama';
    const path = isOllama ? '/api/chat' : '/v1/chat/completions';
    const messages = [
      { role: 'system', content: systemPrompt },
      { role: 'user', content: userPayload },
    ];
    const body = JSON.stringify({
      model: target.model,
      messages,
      stream: true,
    });

    const { response, cleanup } = await this.fetchLoopback(
      target.baseUrl,
      path,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      },
      ctx.signal
    );

    try {
      if (!response.ok) {
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Local runtime stream failed with HTTP ${response.status}.`
        );
      }

      const processLine = (line: string): { chunk?: string; done?: boolean } => {
        const trimmed = line.trim();
        if (!trimmed) return {};
        if (isOllama) {
          try {
            const parsed = JSON.parse(trimmed) as {
              message?: { content?: string };
              response?: string;
              done?: boolean;
            };
            const text = parsed.message?.content ?? parsed.response;
            return { chunk: typeof text === 'string' && text ? text : undefined, done: Boolean(parsed.done) };
          } catch {
            return {};
          }
        }
        if (!trimmed.startsWith('data:')) return {};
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
            throw new AiSecurityError('ABORTED', 'Local AI stream was aborted.');
          }
          const { chunk, done } = processLine(line);
          if (chunk) yield chunk;
          if (done) break;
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
            throw new AiSecurityError('ABORTED', 'Local AI stream was aborted.');
          }
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split(/\r?\n/);
          buffer = lines.pop() ?? '';
          for (const line of lines) {
            if (ctx.signal?.aborted) {
              await reader.cancel().catch(() => {});
              throw new AiSecurityError('ABORTED', 'Local AI stream was aborted.');
            }
            const parsed = processLine(line);
            if (parsed.chunk) yield parsed.chunk;
            if (parsed.done) {
              streamDone = true;
              break;
            }
          }
        }
        if (!streamDone && buffer.trim()) {
          const parsed = processLine(buffer);
          if (parsed.chunk) yield parsed.chunk;
        }
      } catch (err) {
        if (err instanceof AiSecurityError) throw err;
        if (isAbortError(err, ctx.signal)) {
          throw new AiSecurityError('ABORTED', 'Local AI stream was aborted.');
        }
        throw new AiSecurityError(
          'PROVIDER_UNAVAILABLE',
          `Local AI stream interrupted: ${err instanceof Error ? err.message : String(err)}`
        );
      } finally {
        reader.releaseLock();
      }
    } finally {
      cleanup();
    }
  }
}
