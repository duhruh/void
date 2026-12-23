import { describe, expect, it, vi } from 'vitest';
import { MAX_FRAME_SIZE_BYTES } from '../gatekeeper/ipcTransport';
import type { CallerAttribution } from '../gatekeeper/types';
import { createIpcBrokerRouter, MAX_SAFE_IPC_RESPONSE_BYTES } from './ipcBrokerRouter';

const VERIFIED_CALLER: CallerAttribution = {
  pid: 1234,
  uid: 1000,
  processName: 'void-mcp',
  verified: true,
  transport: 'unix-socket',
};

describe('ipcBrokerRouter', () => {
  it('routes valid broker_list, broker_http, and broker_exec actions to handlers', async () => {
    const listBrokerable = vi.fn(async () => [
      {
        handle: 'void://work/openai',
        vaultId: 'work',
        path: 'openai',
        injectMode: 'http_header' as const,
        allowedHosts: ['api.openai.com'],
        requireTouch: false,
        maxLeaseSeconds: 300,
      },
    ]);
    const executeHttp = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: 'OK',
      headers: { 'content-type': 'application/json' },
      body: '{"ok":true}',
      scrubbedCount: 1,
      destinationHost: 'api.openai.com',
    }));
    const executeSubprocess = vi.fn(async () => ({
      ok: true,
      exitCode: 0,
      stdout: 'done',
      stderr: '',
      scrubbedCount: 0,
    }));

    const router = createIpcBrokerRouter({ listBrokerable, executeHttp, executeSubprocess });

    const listRes = await router('broker_list', {}, VERIFIED_CALLER);
    expect(listRes).toMatchObject({ ok: true, entries: [{ handle: 'void://work/openai' }] });
    expect(listBrokerable).toHaveBeenCalledWith(VERIFIED_CALLER);

    const httpRes = await router(
      'broker_http',
      {
        handle: 'void://work/openai',
        method: 'POST',
        url: 'https://api.openai.com/v1/responses',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      },
      VERIFIED_CALLER
    );
    expect(httpRes).toMatchObject({ ok: true, status: 200, scrubbedCount: 1 });
    expect(executeHttp).toHaveBeenCalledWith(
      {
        handle: 'void://work/openai',
        method: 'POST',
        url: 'https://api.openai.com/v1/responses',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      },
      VERIFIED_CALLER
    );

    const execRes = await router(
      'broker_exec',
      {
        secrets: { OPENAI_API_KEY: 'void://work/openai' },
        command: 'node',
        args: ['-e', 'console.log(1)'],
      },
      VERIFIED_CALLER
    );
    expect(execRes).toMatchObject({ ok: true, exitCode: 0, stdout: 'done' });
    expect(executeSubprocess).toHaveBeenCalledWith(
      {
        secrets: { OPENAI_API_KEY: 'void://work/openai' },
        command: 'node',
        args: ['-e', 'console.log(1)'],
      },
      VERIFIED_CALLER
    );
  });

  it('rejects malformed payloads and enforces requireVerifiedCaller when enabled', async () => {
    const router = createIpcBrokerRouter(
      {
        listBrokerable: async () => [],
        executeHttp: async () => ({
          ok: true,
          status: 200,
          statusText: 'OK',
          headers: {},
          body: '',
          scrubbedCount: 0,
          destinationHost: '',
        }),
        executeSubprocess: async () => ({
          ok: true,
          exitCode: 0,
          stdout: '',
          stderr: '',
          scrubbedCount: 0,
        }),
      },
      { requireVerifiedCaller: true }
    );

    const unauth = await router('broker_list', {}, undefined);
    expect(unauth).toEqual({ ok: false, error: 'Unauthorized caller' });

    const badHttp = await router(
      'broker_http',
      { handle: 'not-a-void-handle', method: 'GET', url: 'https://example.com' },
      VERIFIED_CALLER
    );
    expect(badHttp).toMatchObject({ ok: false, error: expect.stringContaining('handle') });

    const badExec = await router(
      'broker_exec',
      { secrets: { A: 123 }, command: 'node' },
      VERIFIED_CALLER
    );
    expect(badExec).toMatchObject({ ok: false, error: expect.stringContaining('secrets') });
  });

  it('truncates oversized broker_http, broker_exec, and broker_list responses cleanly under MAX_FRAME_SIZE_BYTES', async () => {
    const hugeEntries = Array.from({ length: 1000 }, (_, i) => ({
      handle: `void://work/entry-${i}`,
      vaultId: 'work',
      path: `services/provider-${i}/api-key`,
      injectMode: 'http_header' as const,
      allowedHosts: [`api-${i}.example.com`],
      requireTouch: false,
      maxLeaseSeconds: 300,
    }));

    const hugeHttpBody = '🚀"quoted"\n'.repeat(20_000);
    const hugeStdout = '😀out:'.repeat(25_000);
    const hugeStderr = '⚠️err:'.repeat(12_000);

    const router = createIpcBrokerRouter({
      listBrokerable: async () => hugeEntries,
      executeHttp: async () => ({
        ok: true,
        status: 200,
        statusText: 'OK',
        headers: { 'content-type': 'text/plain' },
        body: hugeHttpBody,
        scrubbedCount: 0,
        destinationHost: 'api.example.com',
      }),
      executeSubprocess: async () => ({
        ok: true,
        exitCode: 0,
        stdout: hugeStdout,
        stderr: hugeStderr,
        scrubbedCount: 0,
      }),
    });

    const listRes = await router('broker_list', {}, VERIFIED_CALLER);
    const listJson = JSON.stringify(listRes);
    expect(Buffer.byteLength(listJson, 'utf-8')).toBeLessThanOrEqual(MAX_SAFE_IPC_RESPONSE_BYTES);
    expect(Buffer.byteLength(listJson, 'utf-8')).toBeLessThan(MAX_FRAME_SIZE_BYTES);
    expect(listRes).toMatchObject({ ok: true, truncated: true });
    expect((listRes.entries as unknown[]).length).toBeGreaterThan(0);
    expect((listRes.entries as unknown[]).length).toBeLessThan(hugeEntries.length);

    const httpRes = await router(
      'broker_http',
      { handle: 'void://work/openai', method: 'GET', url: 'https://api.example.com/big' },
      VERIFIED_CALLER
    );
    const httpJson = JSON.stringify(httpRes);
    expect(Buffer.byteLength(httpJson, 'utf-8')).toBeLessThanOrEqual(MAX_SAFE_IPC_RESPONSE_BYTES);
    expect(Buffer.byteLength(httpJson, 'utf-8')).toBeLessThan(MAX_FRAME_SIZE_BYTES);
    expect(httpRes).toMatchObject({ ok: true, truncated: true });
    expect(String(httpRes.body).length).toBeGreaterThan(0);
    expect(String(httpRes.body)).not.toContain('\uFFFD');
    expect(() => JSON.parse(httpJson)).not.toThrow();

    const execRes = await router(
      'broker_exec',
      { secrets: {}, command: 'node' },
      VERIFIED_CALLER
    );
    const execJson = JSON.stringify(execRes);
    expect(Buffer.byteLength(execJson, 'utf-8')).toBeLessThanOrEqual(MAX_SAFE_IPC_RESPONSE_BYTES);
    expect(Buffer.byteLength(execJson, 'utf-8')).toBeLessThan(MAX_FRAME_SIZE_BYTES);
    expect(execRes).toMatchObject({ ok: true, truncated: true });
    const outLen = Buffer.byteLength(String(execRes.stdout), 'utf-8');
    const errLen = Buffer.byteLength(String(execRes.stderr), 'utf-8');
    expect(outLen).toBeGreaterThan(errLen);
    expect(errLen).toBeGreaterThan(0);
    expect(String(execRes.stdout)).not.toContain('\uFFFD');
    expect(String(execRes.stderr)).not.toContain('\uFFFD');
    expect(() => JSON.parse(execJson)).not.toThrow();
  });
});
