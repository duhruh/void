import * as http from 'http';
import { AddressInfo } from 'net';
import { describe, it, expect } from 'vitest';

describe('Vitest global fetch guard', () => {
  it('stubs unmocked calls to signal.void.duhruh.dev without hitting the network', async () => {
    const res = await fetch('https://signal.void.duhruh.dev/sessions/_health_test12345678.json');
    expect(res.status).toBe(200);
    expect(res.headers.get('X-Void-Test-Mock')).toBe('signaling');
    expect(await res.text()).toBe('null');
  });

  it('stubs unmocked calls to legacy Firebase RTDB hosts without hitting the network', async () => {
    const res = await fetch(
      'https://void-52b64-default-rtdb.firebaseio.com/sessions/_health_test12345678.json'
    );
    expect(res.status).toBe(200);
    expect(res.headers.get('X-Void-Test-Mock')).toBe('signaling');
    expect(await res.text()).toBe('null');
  });

  it('blocks unexpected external fetch calls by default', async () => {
    await expect(fetch('https://example.com/unexpected-live-call')).rejects.toThrow(
      /Blocked real external fetch in unit test/
    );
  });

  it('allows real requests to loopback HTTP servers', async () => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const res = await fetch(`http://127.0.0.1:${port}/ping`);
      expect(res.status).toBe(200);
      expect(res.headers.get('X-Void-Test-Mock')).toBeNull();
      expect(await res.json()).toEqual({ ok: true });
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });
});
