import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { PassThrough } from 'stream';
import { describe, expect, it } from 'vitest';
import { decodeNativeMessage, encodeNativeMessage } from '../main/firewall/originBridge';
import { forwardOriginReport, pingVoidDesktop, startOriginHostStdio } from './voidOriginHost';

describe('voidOriginHost', () => {
  it('rejects invalid origins with paths or non-HTTP schemes before dialing IPC', async () => {
    const resPath = await forwardOriginReport({ origin: 'https://github.com/settings/tokens' });
    expect(resPath.ok).toBe(false);

    const resFile = await forwardOriginReport({ origin: 'file:///etc/passwd' });
    expect(resFile.ok).toBe(false);
  });

  it('forwards normalized origin reports over the OS-native IPC endpoint', async () => {
    const endpoint =
      process.platform === 'win32'
        ? `\\\\.\\pipe\\void-origin-host-test-${process.pid}-${Date.now()}`
        : path.join(os.tmpdir(), `void-origin-host-test-${process.pid}-${Date.now()}.sock`);

    let received: Record<string, unknown> | null = null;
    const server = net.createServer((socket) => {
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf-8');
        const nl = buf.indexOf('\n');
        if (nl !== -1) {
          received = JSON.parse(buf.slice(0, nl));
          socket.write(`${JSON.stringify({ ok: true, origin: received?.origin })}\n`);
          socket.end();
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(endpoint, resolve));
    try {
      const res = await forwardOriginReport(
        { origin: 'https://ChatGPT.com', updatedAt: 1700000000000 },
        { endpoint, timeoutMs: 2000 }
      );
      expect(res).toEqual({ ok: true, origin: 'https://chatgpt.com' });
      expect(received).toMatchObject({
        action: 'origin_report',
        origin: 'https://chatgpt.com',
        hostname: 'chatgpt.com',
        updatedAt: 1700000000000,
      });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('degrades cleanly when Void Desktop is not running', async () => {
    const missingEndpoint =
      process.platform === 'win32'
        ? `\\\\.\\pipe\\void-origin-missing-${process.pid}-${Date.now()}`
        : path.join(os.tmpdir(), `void-origin-missing-${process.pid}-${Date.now()}.sock`);

    const res = await forwardOriginReport(
      { origin: 'https://example.com' },
      { endpoint: missingEndpoint, timeoutMs: 500 }
    );
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/not running|unreachable/i);
  });

  it('sends zero-URL origin_ping health checks', async () => {
    const endpoint =
      process.platform === 'win32'
        ? `\\\\.\\pipe\\void-origin-ping-test-${process.pid}-${Date.now()}`
        : path.join(os.tmpdir(), `void-origin-ping-test-${process.pid}-${Date.now()}.sock`);

    let received: Record<string, unknown> | null = null;
    const server = net.createServer((socket) => {
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf-8');
        const nl = buf.indexOf('\n');
        if (nl !== -1) {
          received = JSON.parse(buf.slice(0, nl));
          socket.write(`${JSON.stringify({ ok: true, connected: true })}\n`);
          socket.end();
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(endpoint, resolve));
    try {
      const res = await pingVoidDesktop({ endpoint, timeoutMs: 2000 });
      expect(res).toEqual({ ok: true, connected: true });
      expect(received).toEqual({ action: 'origin_ping' });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('waits for in-flight response and stdout flush when stdin hits EOF immediately', async () => {
    const endpoint =
      process.platform === 'win32'
        ? `\\\\.\\pipe\\void-origin-eof-test-${process.pid}-${Date.now()}`
        : path.join(os.tmpdir(), `void-origin-eof-test-${process.pid}-${Date.now()}.sock`);

    const server = net.createServer((socket) => {
      let buf = '';
      socket.on('data', (chunk) => {
        buf += chunk.toString('utf-8');
        const nl = buf.indexOf('\n');
        if (nl !== -1) {
          const req = JSON.parse(buf.slice(0, nl)) as { origin?: string; action?: string };
          setTimeout(() => {
            if (req.action === 'origin_ping') {
              socket.write(`${JSON.stringify({ ok: true, connected: true })}\n`);
            } else {
              socket.write(`${JSON.stringify({ ok: true, origin: req.origin })}\n`);
            }
            socket.end();
          }, 30);
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(endpoint, resolve));
    try {
      const stdin = new PassThrough();
      const stdout = new PassThrough();
      const outChunks: Buffer[] = [];
      stdout.on('data', (chunk: Buffer) => outChunks.push(chunk));

      const exitCode = await new Promise<number>((resolve) => {
        startOriginHostStdio({
          endpoint,
          timeoutMs: 2000,
          stdin,
          stdout,
          exit: (code) => resolve(code),
        });
        stdin.end(encodeNativeMessage({ origin: 'https://github.com', updatedAt: 1700000000000 }));
      });

      expect(exitCode).toBe(0);
      const decoded = decodeNativeMessage(Buffer.concat(outChunks));
      expect(decoded?.message).toEqual({ ok: true, origin: 'https://github.com' });
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
