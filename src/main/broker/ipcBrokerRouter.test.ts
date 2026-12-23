import { describe, expect, it, vi } from 'vitest';
import type { CallerAttribution } from '../gatekeeper/types';
import { createIpcBrokerRouter } from './ipcBrokerRouter';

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
});
