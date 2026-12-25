import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { describe, expect, it } from 'vitest';
import { forwardOriginReport } from './voidOriginHost';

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
});
