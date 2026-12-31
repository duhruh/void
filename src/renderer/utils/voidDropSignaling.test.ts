import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  buildVoidDropUrl,
  parseVoidDropHash,
  normalizeSignalingUrl,
  isFirebaseDatabaseHost,
  validateIceServers,
  resolveActiveSignalingConfig,
  FirebaseAnonAuth,
  SignalingClient,
  SignalingError,
  DEFAULT_SIGNALING_URL,
  RECOMMENDED_FIREBASE_RULES_OPEN,
  RECOMMENDED_FIREBASE_RULES_AUTH,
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

  it('uses signal.void.duhruh.dev as the default Firebase-backed signaling URL and round-trips drop links', () => {
    expect(DEFAULT_SIGNALING_URL).toBe('https://signal.void.duhruh.dev/');
    expect(isFirebaseDatabaseHost('signal.void.duhruh.dev')).toBe(true);
    expect(new SignalingClient({ databaseUrl: DEFAULT_SIGNALING_URL }).mode).toBe('default');

    const url = buildVoidDropUrl(
      DEFAULT_SIGNALING_URL,
      '0123456789abcdef0123456789abcdef',
      'c'.repeat(64)
    );
    expect(url).toBe(
      `https://duhruh.me/void/drop.html#signal.void.duhruh.dev.0123456789abcdef0123456789abcdef.${'c'.repeat(64)}`
    );
    expect(parseVoidDropHash(new URL(url).hash)).toEqual({
      dbHost: 'signal.void.duhruh.dev',
      sessionId: '0123456789abcdef0123456789abcdef',
      aesKeyHex: 'c'.repeat(64),
      apiKey: undefined,
    });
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

    const putInit = fetchMock.mock.calls[1][1] as RequestInit;
    expect(putInit.method).toBe('PUT');
    const payload = JSON.parse(putInit.body as string);
    expect(payload.protocolVersion).toBe(2);
    expect(payload.metadata).toMatchObject({
      maxAccess: 1,
    });
    expect(typeof payload.metadata.createdAt).toBe('number');
    expect(typeof payload.metadata.expiresAt).toBe('number');
    expect(typeof payload.metadata.senderHeartbeat).toBe('number');
    expect(payload.metadata.expiresAt - payload.metadata.createdAt).toBe(300000);
  });

  it('awaits DELETE cleanup with one retry when GET fails after PUT in checkHealth()', async () => {
    const fetchMock = vi.fn()
      // PUT succeeds
      .mockResolvedValueOnce(mockResponse(200, { ok: true }))
      // GET fails with 401
      .mockResolvedValueOnce(mockResponse(401, { error: 'Permission denied' }))
      // First cleanup DELETE fails with transient 500 -> internal retries or catch
      .mockResolvedValueOnce(mockResponse(500, 'error'))
      .mockResolvedValueOnce(mockResponse(500, 'error'))
      .mockResolvedValueOnce(mockResponse(500, 'error'))
      // Retry cleanup DELETE in checkHealth succeeds
      .mockResolvedValueOnce(mockResponse(200, null));

    const client = new SignalingClient({
      databaseUrl: 'https://test-rtdb.firebaseio.com',
      fetchImpl: fetchMock as any,
    });

    const healthPromise = client.checkHealth();
    await vi.runAllTimersAsync();
    const health = await healthPromise;

    expect(health.ok).toBe(false);
    expect(health.error?.code).toBe('auth_error');
    const methods = fetchMock.mock.calls.map((c) => c[1]?.method);
    expect(methods[0]).toBe('PUT');
    expect(methods[1]).toBe('GET');
    expect(methods.filter((m) => m === 'DELETE').length).toBeGreaterThanOrEqual(2);
  });

  it('publishes valid hardened RTDB rules for open and auth modes', () => {
    for (const [label, raw] of [
      ['open', RECOMMENDED_FIREBASE_RULES_OPEN],
      ['auth', RECOMMENDED_FIREBASE_RULES_AUTH],
    ] as const) {
      expect(raw).not.toContain('===');
      expect(raw).not.toContain('!==');

      const parsed = JSON.parse(raw);
      expect(parsed.rules['.read']).toBe(false);
      expect(parsed.rules['.write']).toBe(false);

      const sessions = parsed.rules.sessions;
      expect(sessions['.read']).toBe(false);
      expect(sessions['.write']).toBe(false);
      expect(sessions['.indexOn']).toEqual(['metadata/expiresAt']);

      const session = sessions.$sessionId;
      expect(session['.read']).toContain('$sessionId.length >= 16');
      expect(session['.read']).toContain('!data.exists()');
      expect(session['.write']).toContain('$sessionId.length >= 16');
      expect(session['.write']).toContain('!data.exists()');
      expect(session['.write']).toContain('!newData.exists()');
      if (label === 'auth') {
        expect(session['.read']).toContain('auth != null');
        expect(session['.write']).toContain('auth != null');
      } else {
        expect(session['.read']).not.toContain('auth != null');
        expect(session['.write']).not.toContain('auth != null');
      }

      expect(session.metadata['.validate']).toContain('86400000');
      expect(session.metadata.expiresAt['.read']).toContain('$sessionId.length >= 16');
      expect(session.metadata.$other['.validate']).toBe(false);
      expect(session.$other['.validate']).toBe(false);
      expect(session.peers.$peerId.$other['.validate']).toBe(false);
      expect(session.peers.$peerId.offer.$other['.validate']).toBe(false);
      expect(session.peers.$peerId.answer.$other['.validate']).toBe(false);
      expect(session.peers.$peerId.candidates.$other['.validate']).toBe(false);
      expect(session.peers.$peerId.candidates.sender.$candId.$other['.validate']).toBe(false);
      expect(session.peers.$peerId.candidates.receiver.$candId.$other['.validate']).toBe(false);
    }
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

  it('normalizes https and loopback http signaling URLs while rejecting insecure remote http', () => {
    expect(normalizeSignalingUrl('https://relay.example.com/')).toEqual({
      baseUrl: 'https://relay.example.com',
      host: 'relay.example.com',
    });
    expect(normalizeSignalingUrl('http://localhost:8787/')).toEqual({
      baseUrl: 'http://localhost:8787',
      host: 'localhost:8787',
    });
    expect(normalizeSignalingUrl('http://127.0.0.1:8787')).toEqual({
      baseUrl: 'http://127.0.0.1:8787',
      host: '127.0.0.1:8787',
    });
    expect(normalizeSignalingUrl('http://[::1]:8787')).toEqual({
      baseUrl: 'http://[::1]:8787',
      host: '[::1]:8787',
    });
    expect(() => normalizeSignalingUrl('http://relay.example.com:8787')).toThrow(SignalingError);
    expect(() => normalizeSignalingUrl('ws://relay.example.com')).toThrow(SignalingError);
  });

  it('validates STUN/TURN ICE server entries cleanly', () => {
    const valid = validateIceServers([
      { urls: 'stun:stun.example.com:3478' },
      { urls: ['turns:turn.example.com:5349', 'turn:turn.example.com:3478'], username: 'u', credential: 'p' },
    ]);
    expect(valid.valid).toBe(true);
    expect(valid.errors).toHaveLength(0);
    expect(valid.servers).toHaveLength(2);
    expect(valid.servers[1]).toMatchObject({ username: 'u', credential: 'p' });

    const invalid = validateIceServers([
      { urls: 'https://not-ice.example.com' },
      { urls: 'stun:' },
    ]);
    expect(invalid.valid).toBe(false);
    expect(invalid.errors.length).toBeGreaterThanOrEqual(2);
    expect(invalid.servers).toHaveLength(0);
  });

  it('resolves active signaling profile with backward-compatible developer fallback', () => {
    expect(
      resolveActiveSignalingConfig({
        developer: {
          signaling_database_url: 'https://legacy-rtdb.firebaseio.com/',
          signaling_api_key: 'AIzaLegacy',
          ice_servers: [{ urls: 'stun:legacy.example.com:3478' }],
        },
      })
    ).toEqual({
      mode: 'default',
      databaseUrl: 'https://legacy-rtdb.firebaseio.com/',
      apiKey: 'AIzaLegacy',
      iceServers: [{ urls: 'stun:legacy.example.com:3478' }],
    });

    expect(
      resolveActiveSignalingConfig({
        void_drop_signaling: {
          mode: 'self-hosted',
          custom_url: 'https://relay.example.com',
          custom_api_key: 'relay-secret',
          ice_servers: [{ urls: 'turns:turn.example.com:5349', username: 'a', credential: 'b' }],
        },
        developer: {
          signaling_database_url: 'https://legacy-rtdb.firebaseio.com/',
          signaling_api_key: 'AIzaLegacy',
        },
      })
    ).toEqual({
      mode: 'self-hosted',
      databaseUrl: 'https://relay.example.com',
      apiKey: 'relay-secret',
      iceServers: [{ urls: 'turns:turn.example.com:5349', username: 'a', credential: 'b' }],
    });

    expect(resolveActiveSignalingConfig(undefined).databaseUrl).toBe(DEFAULT_SIGNALING_URL);
  });

  it('uses Bearer header auth and SSE ?auth= for self-hosted relays without calling Google Identity Toolkit', async () => {
    const fetchMock = vi.fn().mockResolvedValue(mockResponse(200, { ok: true }));
    let sseUrl = '';
    class MockEventSource {
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      constructor(url: string) {
        sseUrl = url;
      }
      addEventListener() {}
      close() {}
    }

    const client = new SignalingClient({
      databaseUrl: 'https://relay.example.com',
      apiKey: 'my-relay-key',
      mode: 'self-hosted',
      fetchImpl: fetchMock as any,
      EventSourceImpl: MockEventSource as any,
    });
    expect(client.authMode).toBe('bearer');

    await client.getSession('0123456789abcdef');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('https://relay.example.com/sessions/0123456789abcdef.json');
    expect(fetchMock.mock.calls[0][1]?.headers?.Authorization).toBe('Bearer my-relay-key');

    const unsub = client.subscribeSessionPeers('0123456789abcdef', {
      onPeersSnapshot: vi.fn(),
      onError: vi.fn(),
    });
    expect(sseUrl).toBe(
      'https://relay.example.com/sessions/0123456789abcdef/peers.json?auth=my-relay-key'
    );
    unsub();
  });
});
