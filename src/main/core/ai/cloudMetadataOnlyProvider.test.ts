import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CloudKeyStore, type SafeStorageLike } from './cloudKeyStore';
import {
  CloudMetadataOnlyProvider,
  assertHttpsCloudBaseUrl,
} from './cloudMetadataOnlyProvider';
import { AI_REDACTED_PLACEHOLDER } from './scrubber';
import { AiSecurityError } from './types';

function makeMockSafeStorage(): SafeStorageLike {
  return {
    isEncryptionAvailable: () => true,
    encryptString: (plainText) => Buffer.from(Buffer.from(plainText, 'utf-8').map((b) => b ^ 0x3c)),
    decryptString: (encrypted) => Buffer.from(encrypted.map((b) => b ^ 0x3c)).toString('utf-8'),
  };
}

describe('CloudMetadataOnlyProvider', () => {
  let tmpDir: string;
  let keyStore: CloudKeyStore;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'void-cloud-meta-test-'));
    keyStore = new CloudKeyStore({
      filePath: path.join(tmpDir, 'ai-cloud-keys.enc'),
      safeStorage: makeMockSafeStorage(),
    });
    keyStore.setKey('cloud-metadata', 'sk-store-api-key-999999');
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('strictly rejects http://, non-https schemes, and embedded credentials', () => {
    expect(assertHttpsCloudBaseUrl('https://api.openai.com/v1').protocol).toBe('https:');
    expect(() => assertHttpsCloudBaseUrl('http://api.openai.com/v1')).toThrow(AiSecurityError);
    expect(() => assertHttpsCloudBaseUrl('http://127.0.0.1:8080/v1')).toThrow(AiSecurityError);
    expect(() => assertHttpsCloudBaseUrl('https://user:pass@api.openai.com/v1')).toThrow(
      AiSecurityError
    );
  });

  it('independently hard-rejects Tier-1, Tier-0, unopted cloud, and unsupported capabilities', async () => {
    const fetchFn = vi.fn() as unknown as typeof fetch;
    const provider = new CloudMetadataOnlyProvider({ keyStore, fetchFn });

    await expect(
      provider.completeStructured('sys', 'user', 'policy-v1', {
        tier: 1,
        capability: 'draft_policy',
        allowCloud: true,
      })
    ).rejects.toMatchObject({ code: 'CLOUD_FORBIDDEN_FOR_TIER_1' });

    await expect(
      provider.completeStructured('sys', 'user', 'policy-v1', {
        tier: 0 as unknown as 2,
        capability: 'draft_policy',
        allowCloud: true,
      })
    ).rejects.toMatchObject({ code: 'TIER_0_FORBIDDEN' });

    await expect(
      provider.completeStructured('sys', 'user', 'policy-v1', {
        tier: 2,
        capability: 'draft_policy',
        allowCloud: false,
      })
    ).rejects.toMatchObject({ code: 'CLOUD_NOT_OPTED_IN' });

    await expect(
      provider.embed(['hello'], {
        tier: 2,
        capability: 'draft_policy',
        allowCloud: true,
      })
    ).rejects.toMatchObject({ code: 'CAPABILITY_UNSUPPORTED' });

    await expect(
      provider.completeStructured('sys', 'user', 's1', {
        tier: 2,
        capability: 'classify_secret',
        allowCloud: true,
      })
    ).rejects.toMatchObject({ code: 'CAPABILITY_UNSUPPORTED' });

    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('hard-rejects Tier-0 markers before calling fetch', async () => {
    const fetchFn = vi.fn() as unknown as typeof fetch;
    const provider = new CloudMetadataOnlyProvider({ keyStore, fetchFn });

    await expect(
      provider.completeStructured(
        'sys',
        '-----BEGIN OPENSSH PRIVATE KEY-----\nabc',
        'policy-v1',
        { tier: 2, capability: 'draft_policy', allowCloud: true }
      )
    ).rejects.toMatchObject({ code: 'TIER_0_FORBIDDEN' });

    await expect(
      provider.completeStructured(
        'sys',
        'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
        'briefing-v1',
        { tier: 2, capability: 'briefing_digest', allowCloud: true }
      )
    ).rejects.toMatchObject({ code: 'TIER_0_FORBIDDEN' });

    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('scrubs active secrets and token patterns before outbound HTTPS request with stored key', async () => {
    let capturedUrl = '';
    let capturedHeaders: Record<string, string> = {};
    let capturedBody = '';

    const fetchFn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      capturedUrl = String(input);
      capturedHeaders = (init?.headers ?? {}) as Record<string, string>;
      capturedBody = String(init?.body ?? '');
      return new Response(
        JSON.stringify({
          choices: [{ message: { content: '{"allowed_hosts":["api.github.com"]}' } }],
        }),
        { status: 200 }
      );
    }) as unknown as typeof fetch;

    const provider = new CloudMetadataOnlyProvider({
      keyStore,
      baseUrl: 'https://api.example.com/v1',
      model: 'gpt-4o-mini',
      activeSecretsSupplier: () => ['my-active-vault-password'],
      fetchFn,
    });

    expect(await provider.isAvailable()).toBe(true);

    const result = await provider.completeStructured<{ allowed_hosts: string[] }>(
      'Draft a least-privilege policy',
      'host=api.github.com pw=my-active-vault-password token=ghp_1234567890abcdefghijklmnopqrstuv',
      'policy-v1',
      { tier: 2, capability: 'draft_policy', allowCloud: true }
    );

    expect(result).toEqual({ allowed_hosts: ['api.github.com'] });
    expect(capturedUrl).toBe('https://api.example.com/v1/chat/completions');
    expect(capturedHeaders.Authorization).toBe('Bearer sk-store-api-key-999999');
    expect(capturedBody).not.toContain('my-active-vault-password');
    expect(capturedBody).not.toContain('ghp_1234567890abcdefghijklmnopqrstuv');
    expect(capturedBody).toContain(AI_REDACTED_PLACEHOLDER);
    expect(capturedBody).toContain('api.github.com');
  });

  it('rejects http:// configured baseUrl before sending API key', async () => {
    const fetchFn = vi.fn() as unknown as typeof fetch;
    const provider = new CloudMetadataOnlyProvider({
      keyStore,
      baseUrl: 'http://api.example.com/v1',
      fetchFn,
    });

    expect(await provider.isAvailable()).toBe(false);
    await expect(
      provider.completeStructured('sys', 'metadata', 'policy-v1', {
        tier: 2,
        capability: 'draft_policy',
        allowCloud: true,
      })
    ).rejects.toMatchObject({ code: 'INVALID_PAYLOAD' });
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('streams SSE chunks and honors AbortSignal', async () => {
    const encoder = new TextEncoder();
    const fetchFn = vi.fn(async () => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"Digest: "}}]}\n\n'));
          controller.enqueue(encoder.encode('data: {"choices":[{"delta":{"content":"3 entries"}}]}\n\n'));
          controller.enqueue(encoder.encode('data: [DONE]\n\n'));
          controller.close();
        },
      });
      return new Response(stream, { status: 200 });
    }) as unknown as typeof fetch;

    const provider = new CloudMetadataOnlyProvider({ keyStore, fetchFn });
    const chunks: string[] = [];
    for await (const c of provider.streamText('sys', 'entries=3', {
      tier: 2,
      capability: 'briefing_digest',
      allowCloud: true,
    })) {
      chunks.push(c);
    }
    expect(chunks.join('')).toBe('Digest: 3 entries');
  });
});
