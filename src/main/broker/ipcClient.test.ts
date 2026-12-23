import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';
import { describe, expect, it } from 'vitest';
import { getEphemeralGatekeeperEndpointPath, MAX_FRAME_SIZE_BYTES } from '../gatekeeper/ipcTransport';
import { brokerExecViaIpc, brokerHttpViaIpc, brokerListViaIpc, sendBrokerIpcRequest } from './ipcClient';

function makeEndpoint(): string {
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\void-broker-cli-test-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  }
  return getEphemeralGatekeeperEndpointPath();
}

function ensureUnixSocketDir(endpoint: string): void {
  if (process.platform !== 'win32') {
    fs.mkdirSync(path.dirname(endpoint), { recursive: true, mode: 0o700 });
  }
}

function cleanupUnixSocket(endpoint: string): void {
  if (process.platform !== 'win32') {
    fs.rmSync(endpoint, { force: true });
  }
}

describe('ipcClient', () => {
  it('sends NDJSON broker actions over OS-native IPC and parses responses', async () => {
    const endpoint = makeEndpoint();
    const received: Record<string, unknown>[] = [];

    const server = net.createServer((socket) => {
      socket.on('error', () => {});
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf-8');
        const nl = buf.indexOf('\n');
        if (nl === -1) return;
        const msg = JSON.parse(buf.slice(0, nl));
        received.push(msg);

        if (msg.action === 'broker_list') {
          socket.end(
            `${JSON.stringify({
              ok: true,
              entries: [
                {
                  handle: 'void://work/openai',
                  vaultId: 'work',
                  path: 'openai',
                  injectMode: 'http_header',
                  allowedHosts: ['api.openai.com'],
                  requireTouch: false,
                  maxLeaseSeconds: 300,
                },
              ],
            })}\n`
          );
        } else if (msg.action === 'broker_http') {
          socket.end(
            `${JSON.stringify({
              ok: true,
              status: 200,
              statusText: 'OK',
              headers: {},
              body: '{"ok":true}',
              scrubbedCount: 0,
              destinationHost: 'api.openai.com',
            })}\n`
          );
        } else if (msg.action === 'broker_exec') {
          socket.end(
            `${JSON.stringify({
              ok: true,
              exitCode: 0,
              stdout: 'hello',
              stderr: '',
              scrubbedCount: 0,
            })}\n`
          );
        }
      });
    });

    ensureUnixSocketDir(endpoint);
    await new Promise<void>((resolve) => server.listen(endpoint, resolve));
    try {
      const list = await brokerListViaIpc({ endpoint });
      expect(list.ok).toBe(true);
      expect(list.entries?.[0].handle).toBe('void://work/openai');

      const http = await brokerHttpViaIpc(
        { handle: 'void://work/openai', method: 'GET', url: 'https://api.openai.com/v1/models' },
        { endpoint }
      );
      expect(http.ok).toBe(true);
      expect(http.status).toBe(200);

      const exec = await brokerExecViaIpc(
        { secrets: { KEY: 'void://work/key' }, command: 'node', args: ['-v'] },
        { endpoint }
      );
      expect(exec.ok).toBe(true);
      expect(exec.stdout).toBe('hello');

      expect(received.map((m) => m.action)).toEqual(['broker_list', 'broker_http', 'broker_exec']);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      cleanupUnixSocket(endpoint);
    }
  });

  it('rejects oversized request and response frames exceeding 64 KB', async () => {
    const endpoint = makeEndpoint();
    await expect(
      sendBrokerIpcRequest(
        'broker_http',
        { body: 'x'.repeat(MAX_FRAME_SIZE_BYTES + 100) },
        { endpoint }
      )
    ).rejects.toThrow(/maximum frame size/i);

    const server = net.createServer((socket) => {
      socket.on('error', () => {});
      socket.on('data', () => {
        socket.end(`${JSON.stringify({ ok: true, body: 'y'.repeat(MAX_FRAME_SIZE_BYTES + 100) })}\n`);
      });
    });

    ensureUnixSocketDir(endpoint);
    await new Promise<void>((resolve) => server.listen(endpoint, resolve));
    try {
      await expect(brokerListViaIpc({ endpoint })).rejects.toThrow(/maximum frame size/i);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      cleanupUnixSocket(endpoint);
    }
  });

  it('returns clear error when Void Gatekeeper IPC endpoint is not running', async () => {
    const endpoint = makeEndpoint();
    await expect(brokerListViaIpc({ endpoint, timeoutMs: 2000 })).rejects.toThrow(/not running/i);
  });
});
