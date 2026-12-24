import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AiOrchestrator,
  EMBEDDED_MICRO_PROVIDER_ID,
  EmbeddedMicroProvider,
  ModelDownloader,
  type BrokerIntentSummary,
  type MicroInferenceBackend,
  type MicroModelManifestEntry,
  type PasteGuardDecision,
} from './index';

function sha256Hex(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

describe('EmbeddedMicroProvider', () => {
  let tmpDir: string;
  let modelsDir: string;
  let downloader: ModelDownloader;
  const payload = Buffer.from('embedded-micro-verified-model-bytes-123456');
  const entry: MicroModelManifestEntry = {
    id: 'test-micro-provider-v1',
    name: 'Test Micro Provider',
    filename: 'test-micro-provider-v1.onnx',
    version: '1.0.0',
    sizeBytes: payload.byteLength,
    downloadUrl:
      'https://github.com/duhruh/void/releases/download/micro-test/test-micro-provider-v1.onnx',
    sha256: sha256Hex(payload),
    capabilities: ['embed', 'classify_secret', 'summarize_intent'],
  };

  async function installVerifiedBundle(): Promise<void> {
    const source = path.join(tmpDir, 'bundle.onnx');
    await fs.promises.writeFile(source, payload);
    await downloader.importLocalBundle(source, entry);
  }

  beforeEach(async () => {
    tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'void-micro-prov-'));
    modelsDir = path.join(tmpDir, 'ai-models');
    downloader = new ModelDownloader({ modelsDir });
  });

  afterEach(async () => {
    vi.restoreAllMocks();
    await fs.promises.rm(tmpDir, { recursive: true, force: true });
  });

  it('reports unavailable and fails closed when bundle is missing, disabled, or tampered', async () => {
    let enabled = true;
    const provider = new EmbeddedMicroProvider({
      downloader,
      manifestEntry: entry,
      isEnabled: () => enabled,
    });

    // Missing bundle
    expect(await provider.isAvailable()).toBe(false);
    await expect(
      provider.embed(['hello'], { tier: 1, capability: 'embed', allowCloud: false })
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' });

    // Installed & enabled
    await installVerifiedBundle();
    expect(await provider.isAvailable()).toBe(true);

    // Disabled
    enabled = false;
    expect(await provider.isAvailable()).toBe(false);
    await expect(
      provider.embed(['hello'], { tier: 1, capability: 'embed', allowCloud: false })
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' });

    // Re-enabled, then tampered on disk
    enabled = true;
    const tampered = Buffer.from(payload);
    tampered[0] ^= 0xff;
    await fs.promises.writeFile(path.join(modelsDir, entry.filename), tampered);
    expect(await provider.isAvailable()).toBe(false);
    await expect(
      provider.embed(['hello'], { tier: 1, capability: 'embed', allowCloud: false })
    ).rejects.toMatchObject({ code: 'PROVIDER_UNAVAILABLE' });
  });

  it('executes 100% offline with zero outbound fetch calls across all capabilities', async () => {
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('Network access is strictly forbidden in EmbeddedMicroProvider'));

    await installVerifiedBundle();
    const provider = new EmbeddedMicroProvider({ downloader, manifestEntry: entry });

    // embed
    const vectors = await provider.embed(
      ['github ssh production key', 'github ssh staging key', 'grocery shopping list'],
      { tier: 1, capability: 'embed', allowCloud: false }
    );
    expect(vectors).toHaveLength(3);
    expect(vectors[0]).toHaveLength(64);
    const dot = (a: number[], b: number[]) => a.reduce((s, v, i) => s + v * b[i], 0);
    expect(dot(vectors[0], vectors[1])).toBeGreaterThan(dot(vectors[0], vectors[2]));

    // classify_secret (warn without leaking raw secret value)
    const secretToken = 'ghp_1234567890abcdefghijklmnopqrstuv';
    const warnDecision = await provider.completeStructured<PasteGuardDecision>(
      'classify paste',
      JSON.stringify({
        text: `export TOKEN=${secretToken}`,
        targetApp: 'Slack',
        matchedHandles: ['void://dev/github-token'],
      }),
      'paste-guard-v1',
      { tier: 1, capability: 'classify_secret', allowCloud: false }
    );
    expect(warnDecision.action).toBe('warn');
    expect(warnDecision.detectedTypes).toContain('github_token');
    expect(warnDecision.matchedHandles).toEqual(['void://dev/github-token']);
    expect(warnDecision.reason).not.toContain(secretToken);

    // classify_secret (allow benign)
    const allowDecision = await provider.completeStructured<PasteGuardDecision>(
      'classify paste',
      JSON.stringify({ text: 'hello world meeting notes', targetApp: 'Notes' }),
      'paste-guard-v1',
      { tier: 1, capability: 'classify_secret', allowCloud: false }
    );
    expect(allowDecision.action).toBe('allow');
    expect(allowDecision.detectedTypes).toEqual([]);

    // summarize_intent (low risk GET vs high risk DELETE + host mismatch)
    const lowIntent = await provider.completeStructured<BrokerIntentSummary>(
      'summarize intent',
      JSON.stringify({ method: 'GET', host: 'api.github.com', path: '/user' }),
      'broker-intent-v1',
      { tier: 1, capability: 'summarize_intent', allowCloud: false }
    );
    expect(lowIntent.riskLevel).toBe('low');
    expect(lowIntent.signals).toContain('read_only');

    const highIntent = await provider.completeStructured<BrokerIntentSummary>(
      'summarize intent',
      JSON.stringify({
        method: 'DELETE',
        host: 'evil.example',
        path: '/repos/org/prod',
        hostMismatch: true,
      }),
      'broker-intent-v1',
      { tier: 1, capability: 'summarize_intent', allowCloud: false }
    );
    expect(highIntent.riskLevel).toBe('high');
    expect(highIntent.signals).toContain('destructive_intent');
    expect(highIntent.signals).toContain('host_mismatch');

    // streamText
    const streamed: string[] = [];
    for await (const chunk of provider.streamText(
      'summarize intent',
      JSON.stringify({ method: 'POST', host: 'api.example.com', path: '/items' }),
      { tier: 1, capability: 'summarize_intent', allowCloud: false }
    )) {
      streamed.push(chunk);
    }
    expect(streamed.join('')).toContain('POST api.example.com/items');

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('supports injectable MicroInferenceBackend and loads verified bundle path once', async () => {
    await installVerifiedBundle();
    const backend: MicroInferenceBackend = {
      id: 'mock-onnx-runtime',
      load: vi.fn(async () => {}),
      isReady: vi.fn(async () => true),
      embed: vi.fn(async (texts) => texts.map(() => [1, 0, 0])),
      classifySecret: vi.fn(async () => ({
        action: 'allow',
        matchedHandles: [],
        detectedTypes: [],
        targetApp: 'TestApp',
        reason: 'Clean',
      })),
      summarizeIntent: vi.fn(async () => ({
        summary: 'GET /ok',
        riskLevel: 'low',
        signals: ['read_only'],
      })),
    };

    const provider = new EmbeddedMicroProvider({ downloader, manifestEntry: entry, backend });
    await provider.embed(['a'], { tier: 1, capability: 'embed', allowCloud: false });
    await provider.embed(['b'], { tier: 1, capability: 'embed', allowCloud: false });

    expect(backend.load).toHaveBeenCalledTimes(1);
    expect(backend.load).toHaveBeenCalledWith(path.join(modelsDir, entry.filename), undefined);
    expect(backend.embed).toHaveBeenCalledTimes(2);
  });

  it('integrates with AiOrchestrator Tier-1 routing and refuses unsupported capabilities', async () => {
    await installVerifiedBundle();
    const provider = new EmbeddedMicroProvider({ downloader, manifestEntry: entry });
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'embedded-micro',
        tier2Provider: 'disabled',
        embeddedMicro: { enabled: true, modelId: entry.id, verifiedSha256: entry.sha256 },
      },
    });
    orchestrator.registerProvider(provider);

    const status = await orchestrator.getStatusSnapshot();
    expect(status.activeTier1ProviderId).toBe(EMBEDDED_MICRO_PROVIDER_ID);
    expect(status.cloudActive).toBe(false);
    expect(status.providers.find((p) => p.id === EMBEDDED_MICRO_PROVIDER_ID)?.available).toBe(true);

    const vecs = await orchestrator.embed(['ssh key'], {
      tier: 1,
      capability: 'embed',
      allowCloud: true, // orchestrator forces false for Tier 1
    });
    expect(vecs).toHaveLength(1);

    await expect(
      orchestrator.completeStructured('sys', 'payload', 'doc-v1', {
        tier: 1,
        capability: 'doc_qa',
        allowCloud: false,
      })
    ).rejects.toMatchObject({ code: 'CAPABILITY_UNSUPPORTED' });
  });

  it('never allows an injected ready backend to bypass a corrupt bundle on disk', async () => {
    await installVerifiedBundle();
    const tampered = Buffer.from(payload);
    tampered[2] ^= 0x55;
    await fs.promises.writeFile(path.join(modelsDir, entry.filename), tampered);

    const backend: MicroInferenceBackend = {
      isReady: () => true,
      embed: async () => [[0]],
      classifySecret: async () => ({
        action: 'allow',
        matchedHandles: [],
        detectedTypes: [],
        targetApp: 'x',
        reason: 'ok',
      }),
      summarizeIntent: async () => ({ summary: 'ok', riskLevel: 'low', signals: [] }),
    };

    const provider = new EmbeddedMicroProvider({
      downloader,
      manifestEntry: entry,
      backend,
      allowReadyBackendWithoutBundle: true,
    });
    expect(await provider.isAvailable()).toBe(false);
  });
});
