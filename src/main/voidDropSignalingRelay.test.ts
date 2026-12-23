import { describe, it, expect, afterEach } from 'vitest';
import type http from 'node:http';
import type { AddressInfo } from 'node:net';
// @ts-expect-error Zero-dependency ESM relay server has no .d.ts
import { createSignalingRelayServer } from '../../contrib/signaling/server.mjs';
import { SignalingClient, SignalingError } from '../renderer/utils/voidDropSignaling';

interface RunningServer {
  server: http.Server;
  baseUrl: string;
  close: () => Promise<void>;
}

async function startRelay(options: Record<string, any> = {}): Promise<RunningServer> {
  const server: http.Server = createSignalingRelayServer(options);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    server,
    baseUrl,
    close: () =>
      new Promise<void>((resolve) => {
        server.close(() => resolve());
      }),
  };
}

async function readSseEvents(
  url: string,
  headers: Record<string, string>,
  expectedCount: number,
  timeoutMs = 3000
): Promise<{ events: Array<{ event: string; data: any }>; abort: () => void }> {
  const controller = new AbortController();
  const res = await fetch(url, {
    headers: { Accept: 'text/event-stream', ...headers },
    signal: controller.signal,
  });
  expect(res.ok).toBe(true);
  expect(res.headers.get('content-type')).toContain('text/event-stream');

  const reader = res.body!.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  const events: Array<{ event: string; data: any }> = [];

  const pump = async () => {
    while (events.length < expectedCount) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const frames = buffer.split('\n\n');
      buffer = frames.pop() || '';
      for (const frame of frames) {
        let event = 'message';
        let rawData = '';
        for (const line of frame.split('\n')) {
          if (line.startsWith('event:')) event = line.slice(6).trim();
          if (line.startsWith('data:')) rawData = line.slice(5).trim();
        }
        if (rawData !== '') {
          events.push({ event, data: JSON.parse(rawData) });
        }
      }
    }
  };

  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    await pump();
  } catch (err: any) {
    if (err?.name !== 'AbortError') throw err;
  } finally {
    clearTimeout(timer);
  }

  return { events, abort: () => controller.abort() };
}

describe('contrib/signaling self-hostable relay server', () => {
  const activeServers: RunningServer[] = [];

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop()!;
      await srv.close();
    }
  });

  it('completes a full SignalingClient end-to-end handshake with SSE streaming', async () => {
    const relay = await startRelay({ keepaliveIntervalMs: 60_000 });
    activeServers.push(relay);

    // Health endpoint
    const healthRes = await fetch(`${relay.baseUrl}/health`);
    expect(healthRes.status).toBe(200);
    const healthBody = await healthRes.json();
    expect(healthBody.ok).toBe(true);
    expect(healthBody.activeSessions).toBe(0);
    expect(typeof healthBody.uptimeSeconds).toBe('number');

    const client = new SignalingClient({
      databaseUrl: relay.baseUrl,
      mode: 'self-hosted',
    });

    const probe = await client.checkHealth();
    expect(probe.ok).toBe(true);
    expect(probe.authMode).toBe('open');
    expect(probe.host).toContain('127.0.0.1:');

    const sessionId = 'abcdef0123456789abcdef0123456789';
    const peerId = 'peer-receiver-01';
    const now = Date.now();

    // Publish session
    await client.publishSession(sessionId, {
      protocolVersion: 2,
      metadata: {
        createdAt: now,
        expiresAt: now + 300_000,
        maxAccess: 1,
        senderHeartbeat: now,
      },
    });

    const afterPublishHealth = await (await fetch(`${relay.baseUrl}/health`)).json();
    expect(afterPublishHealth.activeSessions).toBe(1);

    // Start SSE listener on peers
    const ssePromise = readSseEvents(`${relay.baseUrl}/sessions/${sessionId}/peers.json`, {}, 4);

    // Give stream a moment to attach
    await new Promise((r) => setTimeout(r, 40));

    // Receiver writes offer
    const offerRes = await fetch(`${relay.baseUrl}/sessions/${sessionId}/peers/${peerId}/offer.json`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: 'offer', sdp: 'v=0 offer-sdp' }),
    });
    expect(offerRes.status).toBe(200);

    // Sender writes answer via SignalingClient
    await client.putPeerAnswer(sessionId, peerId, { type: 'answer', sdp: 'v=0 answer-sdp' });

    // Sender posts ICE candidate (auto-generated ID)
    const candPush = await client.postPeerCandidate(sessionId, peerId, 'sender', {
      candidate: 'candidate:1 1 UDP 2122252543 127.0.0.1 54321 typ host',
      sdpMid: '0',
      sdpMLineIndex: 0,
    });
    expect(typeof candPush?.name).toBe('string');

    // Receiver posts ICE candidate
    const rxCandRes = await fetch(
      `${relay.baseUrl}/sessions/${sessionId}/peers/${peerId}/candidates/receiver.json`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          candidate: 'candidate:2 1 UDP 2122252543 127.0.0.1 54322 typ host',
          sdpMid: '0',
          sdpMLineIndex: 0,
        }),
      }
    );
    expect(rxCandRes.status).toBe(200);

    const sse = await ssePromise;
    sse.abort();
    expect(sse.events[0]).toEqual({ event: 'put', data: { path: '/', data: null } });
    expect(sse.events.some((e) => e.event === 'put' && e.data.path === `/${peerId}/offer`)).toBe(true);
    expect(sse.events.some((e) => e.event === 'put' && e.data.path === `/${peerId}/answer`)).toBe(true);
    expect(
      sse.events.some((e) => e.event === 'put' && e.data.path.startsWith(`/${peerId}/candidates/sender/`))
    ).toBe(true);

    // Verify full peer state via SignalingClient
    const peers = await client.getPeers(sessionId);
    expect(peers?.[peerId]?.offer).toEqual({ type: 'offer', sdp: 'v=0 offer-sdp' });
    expect(peers?.[peerId]?.answer).toEqual({ type: 'answer', sdp: 'v=0 answer-sdp' });
    expect(Object.keys(peers?.[peerId]?.candidates?.sender || {})).toHaveLength(1);
    expect(Object.keys(peers?.[peerId]?.candidates?.receiver || {})).toHaveLength(1);

    // Metadata heartbeat patch
    await client.patchMetadata(sessionId, { senderHeartbeat: now + 15_000 });
    const session = await client.getSession(sessionId);
    expect(session?.metadata?.senderHeartbeat).toBe(now + 15_000);

    // Delete peer & session cleanup
    await client.deletePeer(sessionId, peerId);
    expect(await client.getPeers(sessionId)).toBeNull();

    await client.deleteSession(sessionId);
    expect(await client.getSession(sessionId)).toBeNull();
    const afterDeleteHealth = await (await fetch(`${relay.baseUrl}/health`)).json();
    expect(afterDeleteHealth.activeSessions).toBe(0);
  });

  it('enforces API key authentication via Bearer header and ?auth= query parameter', async () => {
    const relay = await startRelay({ apiKey: 'super-secret-relay-key' });
    activeServers.push(relay);

    // /health remains accessible without credentials
    const healthRes = await fetch(`${relay.baseUrl}/health`);
    expect(healthRes.status).toBe(200);

    // Unauthenticated client rejected with 401
    const unauthClient = new SignalingClient({
      databaseUrl: relay.baseUrl,
      mode: 'self-hosted',
    });
    await expect(
      unauthClient.publishSession('session-auth-0001', {
        metadata: { createdAt: Date.now(), expiresAt: Date.now() + 60_000 },
      })
    ).rejects.toMatchObject({ code: 'auth_error', status: 401 });

    // Wrong API key rejected with 401
    const badKeyClient = new SignalingClient({
      databaseUrl: relay.baseUrl,
      apiKey: 'wrong-key',
      mode: 'self-hosted',
    });
    await expect(badKeyClient.getSession('session-auth-0001')).rejects.toBeInstanceOf(SignalingError);
    await expect(badKeyClient.getSession('session-auth-0001')).rejects.toMatchObject({
      code: 'auth_error',
      status: 401,
    });

    // Correct API key works via Bearer header (SignalingClient)
    const authClient = new SignalingClient({
      databaseUrl: relay.baseUrl,
      apiKey: 'super-secret-relay-key',
      mode: 'self-hosted',
    });
    const probe = await authClient.checkHealth();
    expect(probe.ok).toBe(true);
    expect(probe.authMode).toBe('bearer');

    const now = Date.now();
    await authClient.publishSession('session-auth-0001', {
      metadata: { createdAt: now, expiresAt: now + 60_000 },
    });

    // Also works via ?auth= query param (used by browser EventSource)
    const queryRes = await fetch(
      `${relay.baseUrl}/sessions/session-auth-0001.json?auth=super-secret-relay-key`
    );
    expect(queryRes.status).toBe(200);
    const data = await queryRes.json();
    expect(data?.metadata?.createdAt).toBe(now);
  });

  it('caps session TTL at 24h, prunes expired sessions, and rejects oversized payloads', async () => {
    let clock = 1_700_000_000_000;
    const relay = await startRelay({
      now: () => clock,
      maxBodyBytes: 1024,
      pruneIntervalMs: 60_000,
    });
    activeServers.push(relay);

    const client = new SignalingClient({
      databaseUrl: relay.baseUrl,
      mode: 'self-hosted',
    });

    const sid = 'session-ttl-test-01';
    await client.publishSession(sid, {
      metadata: {
        createdAt: clock,
        expiresAt: clock + 10 * 86_400_000, // Attempt 10-day TTL
      },
    });
    const created = await client.getSession(sid);
    expect(created.metadata.expiresAt).toBe(clock + 86_400_000); // Capped at 24h

    // Advance past 24h -> expired & pruned
    clock += 86_400_000 + 1000;
    expect(await client.getSession(sid)).toBeNull();
    const health = await (await fetch(`${relay.baseUrl}/health`)).json();
    expect(health.activeSessions).toBe(0);

    // Oversized body rejected with 413
    const bigRes = await fetch(`${relay.baseUrl}/sessions/session-big-0001.json`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pad: 'x'.repeat(2048) }),
    });
    expect(bigRes.status).toBe(413);

    // Invalid session ID rejected with 400
    const badIdRes = await fetch(`${relay.baseUrl}/sessions/bad.json`);
    expect(badIdRes.status).toBe(400);
  });
});
