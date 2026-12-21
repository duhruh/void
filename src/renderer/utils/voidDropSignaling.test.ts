import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  buildVoidDropUrl,
  parseVoidDropHash,
  FirebaseAnonAuth,
  SignalingClient,
  SignalingError,
} from './voidDropSignaling';

function mockResponse(status: number, body: any): Response {
  const text = body === undefined ? '' : typeof body === 'string' ? body : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    text: vi.fn().mockResolvedValue(text),
    json: vi.fn().mockImplementation(() => {
      if (typeof body !== 'string') return Promise.resolve(body);
      try {
        return Promise.resolve(JSON.parse(body));
      } catch (err) {
        return Promise.reject(err);
      }
    }),
  } as unknown as Response;
}

describe('voidDropSignaling', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  it('builds and parses Void Drop URLs with and without API key', () => {
    const urlOpen = buildVoidDropUrl(
      'https://example-rtdb.firebaseio.com/',
      '0123456789abcdef0123456789abcdef',
      'a'.repeat(64)
    );
    expect(urlOpen).toBe(
      `https://duhruh.me/void/drop.html#example-rtdb.firebaseio.com.0123456789abcdef0123456789abcdef.${'a'.repeat(64)}`
    );
    expect(parseVoidDropHash(new URL(urlOpen).hash)).toEqual({
      dbHost: 'example-rtdb.firebaseio.com',
      sessionId: '0123456789abcdef0123456789abcdef',
      aesKeyHex: 'a'.repeat(64),
      apiKey: undefined,
    });

    const urlAuth = buildVoidDropUrl(
      'https://example-rtdb.firebaseio.com/',
      '0123456789abcdef0123456789abcdef',
      'b'.repeat(64),
      'AIzaSyTest+Key'
    );
    expect(parseVoidDropHash(new URL(urlAuth).hash)).toEqual({
      dbHost: 'example-rtdb.firebaseio.com',
      sessionId: '0123456789abcdef0123456789abcdef',
      aesKeyHex: 'b'.repeat(64),
      apiKey: 'AIzaSyTest+Key',
    });

    expect(parseVoidDropHash('#bad')).toBeNull();
  });

  it('fetches, caches, and refreshes Firebase anonymous auth tokens', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(mockResponse(200, { idToken: 'tok1', refreshToken: 'ref1', expiresIn: '3600' }))
      .mockResolvedValueOnce(mockResponse(200, { id_token: 'tok2', refresh_token: 'ref2', expires_in: '3600' }));

    const auth = new FirebaseAnonAuth('AIzaKey', fetchMock as any);
    expect(await auth.getToken()).toBe('tok1');
    // Cached
    expect(await auth.getToken()).toBe('tok1');
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Force refresh uses securetoken endpoint
    expect(await auth.getToken(true)).toBe('tok2');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1][0]).toContain('securetoken.googleapis.com');
  });

  it('surfaces clear error when Firebase Anonymous Sign-In is disabled', async () => {
    const fetchMock = vi.fn().mockResolvedValue(
      mockResponse(400, { error: { message: 'OPERATION_NOT_ALLOWED' } })
    );
    const auth = new FirebaseAnonAuth('AIzaKey', fetchMock as any);
    await expect(auth.getToken()).rejects.toMatchObject({
      code: 'auth_error',
      message: expect.stringContaining('Anonymous Sign-In is disabled'),
    });
  });

  it('throws immediate auth_error on 401 without API key', async () => {
    const fetchMock = vi.fn().mockResolvedValue(mockResponse(401, { error: 'Permission denied' }));
    const client = new SignalingClient({
      databaseUrl: 'https://test-rtdb.firebaseio.com',
      fetchImpl: fetchMock as any,
    });

    await expect(client.publishSession('0123456789abcdef', { ok: true })).rejects.toBeInstanceOf(SignalingError);
    await expect(client.publishSession('0123456789abcdef', { ok: true })).rejects.toMatchObject({
      code: 'auth_error',
      status: 401,
    });
  });

  it('refreshes token once on 401 when API key is configured, then succeeds or surfaces auth_error', async () => {
    const fetchMock = vi.fn()
      // Initial signUp -> tok1
      .mockResolvedValueOnce(mockResponse(200, { idToken: 'tok1', refreshToken: 'ref1', expiresIn: '3600' }))
      // RTDB call with tok1 -> 401
      .mockResolvedValueOnce(mockResponse(401, { error: 'Auth expired' }))
      // Token refresh -> tok2
      .mockResolvedValueOnce(mockResponse(200, { id_token: 'tok2', refresh_token: 'ref2', expires_in: '3600' }))
      // RTDB retry with tok2 -> 200
      .mockResolvedValueOnce(mockResponse(200, { ok: true }));

    const client = new SignalingClient({
      databaseUrl: 'https://test-rtdb.firebaseio.com',
      apiKey: 'AIzaKey',
      fetchImpl: fetchMock as any,
    });

    const result = await client.publishSession('0123456789abcdef', { hello: 'world' });
    expect(result).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(fetchMock.mock.calls[3][0]).toContain('auth=tok2');
  });

  it('retries transient 500 errors and checks full write/read/delete in checkHealth()', async () => {
    const fetchMock = vi.fn()
      // First PUT -> 500
      .mockResolvedValueOnce(mockResponse(500, 'error'))
      // Retry PUT -> 200
      .mockResolvedValueOnce(mockResponse(200, { ping: 1 }))
      // GET -> 200
      .mockResolvedValueOnce(mockResponse(200, { ping: 1 }))
      // DELETE -> 200
      .mockResolvedValueOnce(mockResponse(200, null));

    const client = new SignalingClient({
      databaseUrl: 'https://test-rtdb.firebaseio.com',
      fetchImpl: fetchMock as any,
    });

    const healthPromise = client.checkHealth();
    await vi.runAllTimersAsync();
    const health = await healthPromise;

    expect(health.ok).toBe(true);
    expect(health.authMode).toBe('open');
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });

  it('stops SSE reconnect loop immediately and calls onError on 401 probe during subscribeSessionPeers', async () => {
    const listeners: Record<string, Function[]> = {};
    const mockClose = vi.fn();
    class MockEventSource {
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      constructor(_url: string) {
        setTimeout(() => this.onerror?.(), 10);
      }
      addEventListener(type: string, cb: Function) {
        listeners[type] = listeners[type] || [];
        listeners[type].push(cb);
      }
      close() {
        mockClose();
      }
    }

    const fetchMock = vi.fn().mockResolvedValue(mockResponse(401, { error: 'Permission denied' }));
    const client = new SignalingClient({
      databaseUrl: 'https://test-rtdb.firebaseio.com',
      fetchImpl: fetchMock as any,
      EventSourceImpl: MockEventSource as any,
    });

    const onError = vi.fn();
    const unsub = client.subscribeSessionPeers('0123456789abcdef', {
      onPeersSnapshot: vi.fn(),
      onError,
    });

    await vi.advanceTimersByTimeAsync(50);
    expect(onError).toHaveBeenCalledTimes(1);
    expect(onError.mock.calls[0][0].code).toBe('auth_error');
    unsub();
  });
});
