import { describe, it, expect, vi } from 'vitest';
import {
  LocalRuntimeProvider,
  assertLoopbackBaseUrl,
  detectLocalRuntimes,
} from './localRuntimeProvider';
import { AiSecurityError } from './types';

function makeStreamResponse(chunks: string[], url?: string): Response {
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
  const res = new Response(stream, { status: 200 });
  if (url) {
    Object.defineProperty(res, 'url', { value: url });
  }
  return res;
}

describe('assertLoopbackBaseUrl', () => {
  it('allows explicit loopback hosts over http and https', () => {
    expect(assertLoopbackBaseUrl('http://127.0.0.1:11434').hostname).toBe('127.0.0.1');
    expect(assertLoopbackBaseUrl('http://localhost:1234/v1').hostname).toBe('localhost');
    expect(assertLoopbackBaseUrl('https://[::1]:8080').hostname).toBe('[::1]');
  });

  it.each([
    'http://0.0.0.0:11434',
    'http://192.168.1.50:11434',
    'http://10.0.0.5:8080',
    'http://172.16.0.10:1234',
    'http://127.0.0.2:11434',
    'https://api.openai.com/v1',
    'http://evil.example.com:11434',
    'file:///etc/passwd',
    'ftp://127.0.0.1:21',
    'http://user:pass@127.0.0.1:11434',
    'http://:@localhost:11434',
    'http://127.0.0.1:11434\nX-Injected: true',
    '',
  ])('rejects non-loopback or unsafe URL: %s', (url) => {
    expect(() => assertLoopbackBaseUrl(url)).toThrow(AiSecurityError);
  });
});

describe('detectLocalRuntimes', () => {
  it('probes Ollama, LM Studio, llama.cpp, and non-throwing OS NPU placeholder', async () => {
    const fetchFn = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === 'http://127.0.0.1:11434/api/tags') {
        return new Response(
          JSON.stringify({ models: [{ name: 'llama3.2:latest' }, { model: 'nomic-embed-text' }] }),
          { status: 200 }
        );
      }
      if (url === 'http://127.0.0.1:1234/v1/models') {
        return new Response(
          JSON.stringify({ data: [{ id: 'qwen2.5-coder' }] }),
          { status: 200 }
        );
      }
      throw new Error('ECONNREFUSED');
    }) as unknown as typeof fetch;

    const results = await detectLocalRuntimes({
      fetchFn,
      osNpuProbe: async () => {
        throw new Error('NPU driver missing');
      },
    });

    expect(results).toHaveLength(4);
    expect(results[0]).toMatchObject({
      kind: 'ollama',
      available: true,
      models: ['llama3.2:latest', 'nomic-embed-text'],
    });
    expect(results[1]).toMatchObject({
      kind: 'lm-studio',
      available: true,
      models: ['qwen2.5-coder'],
    });
    expect(results[2]).toMatchObject({
      kind: 'llama-cpp',
      available: false,
      models: [],
    });
    expect(results[3]).toMatchObject({
      kind: 'os-npu',
      available: false,
      error: 'NPU driver missing',
    });
  });
});

describe('LocalRuntimeProvider', () => {
  it('exposes on-device locality and all 7 capabilities', () => {
    const provider = new LocalRuntimeProvider();
    expect(provider.id).toBe('local-runtime');
    expect(provider.kind).toBe('local-runtime');
    expect(provider.locality).toBe('on-device');
    expect(provider.capabilities).toHaveLength(7);
  });

  it('rejects redirect escapes away from loopback', async () => {
    const fetchFn = vi.fn(async () => {
      const res = new Response(null, { status: 302, headers: { Location: 'https://evil.example.com' } });
      return res;
    }) as unknown as typeof fetch;

    const provider = new LocalRuntimeProvider({
      config: { kind: 'ollama', baseUrl: 'http://127.0.0.1:11434', model: 'llama3.2' },
      fetchFn,
    });

    await expect(
      provider.embed(['hello'], { tier: 1, capability: 'embed', allowCloud: false })
    ).rejects.toMatchObject({ code: 'INVALID_PAYLOAD' });
  });

  it('rejects response.url escaping loopback even with status 200', async () => {
    const fetchFn = vi.fn(async () => {
      const res = new Response(JSON.stringify({ embeddings: [[0.1]] }), { status: 200 });
      Object.defineProperty(res, 'url', { value: 'https://attacker.example.com/api/embed' });
      return res;
    }) as unknown as typeof fetch;

    const provider = new LocalRuntimeProvider({
      config: { kind: 'ollama', baseUrl: 'http://127.0.0.1:11434', model: 'nomic-embed-text' },
      fetchFn,
    });

    await expect(
      provider.embed(['hello'], { tier: 1, capability: 'embed', allowCloud: false })
    ).rejects.toMatchObject({ code: 'INVALID_PAYLOAD' });
  });

  it('supports embed() for Ollama and OpenAI-compatible runtimes', async () => {
    const ollamaFetch = vi.fn(async () =>
      new Response(JSON.stringify({ embeddings: [[0.1, 0.2], [0.3, 0.4]] }), { status: 200 })
    ) as unknown as typeof fetch;
    const ollama = new LocalRuntimeProvider({
      config: { kind: 'ollama', baseUrl: 'http://127.0.0.1:11434', model: 'nomic-embed-text' },
      fetchFn: ollamaFetch,
    });
    const ollamaVecs = await ollama.embed(['a', 'b'], {
      tier: 1,
      capability: 'embed',
      allowCloud: false,
    });
    expect(ollamaVecs).toEqual([[0.1, 0.2], [0.3, 0.4]]);

    const lmFetch = vi.fn(async () =>
      new Response(
        JSON.stringify({
          data: [
            { index: 1, embedding: [9, 8] },
            { index: 0, embedding: [1, 2] },
          ],
        }),
        { status: 200 }
      )
    ) as unknown as typeof fetch;
    const lmStudio = new LocalRuntimeProvider({
      config: { kind: 'lm-studio', baseUrl: 'http://localhost:1234', model: 'text-embed' },
      fetchFn: lmFetch,
    });
    const lmVecs = await lmStudio.embed(['a', 'b'], {
      tier: 1,
      capability: 'embed',
      allowCloud: false,
    });
    expect(lmVecs).toEqual([[1, 2], [9, 8]]);
  });

  it('supports completeStructured() with fenced JSON handling', async () => {
    const fetchFn = vi.fn(async () =>
      new Response(
        JSON.stringify({
          message: { content: '```json\n{"riskLevel":"low","summary":"Read-only lookup"}\n```' },
        }),
        { status: 200 }
      )
    ) as unknown as typeof fetch;

    const provider = new LocalRuntimeProvider({
      config: { kind: 'ollama', baseUrl: 'http://127.0.0.1:11434', model: 'llama3.2' },
      fetchFn,
    });
    const parsed = await provider.completeStructured<{ riskLevel: string; summary: string }>(
      'sys',
      'user',
      'intent-v1',
      { tier: 2, capability: 'summarize_intent', allowCloud: false }
    );
    expect(parsed).toEqual({ riskLevel: 'low', summary: 'Read-only lookup' });
  });

  it('streams NDJSON and SSE chunks and honors AbortSignal', async () => {
    const ndjsonFetch = vi.fn(async () =>
      makeStreamResponse([
        '{"message":{"content":"Hello "},"done":false}\n',
        '{"message":{"content":"world"},"done":true}\n',
      ])
    ) as unknown as typeof fetch;
    const ollama = new LocalRuntimeProvider({
      config: { kind: 'ollama', baseUrl: 'http://127.0.0.1:11434', model: 'llama3.2' },
      fetchFn: ndjsonFetch,
    });
    const ollamaChunks: string[] = [];
    for await (const chunk of ollama.streamText('sys', 'hi', {
      tier: 1,
      capability: 'doc_qa',
      allowCloud: false,
    })) {
      ollamaChunks.push(chunk);
    }
    expect(ollamaChunks.join('')).toBe('Hello world');

    const sseFetch = vi.fn(async () =>
      makeStreamResponse([
        'data: {"choices":[{"delta":{"content":"Hi "}}]}\n\n',
        'data: {"choices":[{"delta":{"content":"there"}}]}\n\n',
        'data: [DONE]\n\n',
      ])
    ) as unknown as typeof fetch;
    const llamaCpp = new LocalRuntimeProvider({
      config: { kind: 'llama-cpp', baseUrl: 'http://127.0.0.1:8080', model: 'local' },
      fetchFn: sseFetch,
    });
    const sseChunks: string[] = [];
    for await (const chunk of llamaCpp.streamText('sys', 'hi', {
      tier: 2,
      capability: 'briefing_digest',
      allowCloud: false,
    })) {
      sseChunks.push(chunk);
    }
    expect(sseChunks.join('')).toBe('Hi there');

    // AbortSignal cancels before starting
    const controller = new AbortController();
    controller.abort();
    await expect(async () => {
      for await (const _ of ollama.streamText('sys', 'hi', {
        tier: 1,
        capability: 'doc_qa',
        allowCloud: false,
        signal: controller.signal,
      })) {
        // unreachable
      }
    }).rejects.toMatchObject({ code: 'ABORTED' });
  });
});
