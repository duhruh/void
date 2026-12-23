import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import { describe, expect, it, vi } from 'vitest';
import {
  getEphemeralGatekeeperEndpointPath,
  getGatekeeperEndpointPath,
  hashEndpointIdentity,
  MAX_FRAME_SIZE_BYTES,
  NodeSocketTransport,
  validatePeerIdentity,
  validateUnixSocketDirMetadata,
  validateUnixSocketFileMetadata,
} from './ipcTransport';

function makeTestEndpoint(): string {
  const rand = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
  if (process.platform === 'win32') {
    return `\\\\.\\pipe\\void-gatekeeper-test-${rand}`;
  }
  return path.join(os.tmpdir(), `void-gatekeeper-${process.geteuid?.() ?? 0}`, `test-${rand}.sock`);
}

function sendRaw(endpoint: string, data: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = net.createConnection(endpoint, () => {
      if (!sock.destroyed) {
        sock.write(data);
      }
    });
    let out = '';
    sock.on('data', (chunk) => {
      out += chunk.toString('utf-8');
    });
    sock.on('end', () => resolve(out));
    sock.on('close', () => resolve(out));
    sock.on('error', (err: NodeJS.ErrnoException) => {
      // Server may immediately destroy the socket when peer verification throws/fails.
      if (err.code === 'EPIPE' || err.code === 'ECONNRESET') {
        resolve(out);
        return;
      }
      reject(err);
    });
  });
}

describe('ipcTransport', () => {
  it('derives deterministic OS-native endpoint paths matching Go implementation', () => {
    const sid = 'S-1-5-21-3623811015-3361044348-30300820-1013';
    const expectedPipe = `\\\\.\\pipe\\void-gatekeeper-${hashEndpointIdentity(sid)}`;
    expect(getGatekeeperEndpointPath({ platform: 'win32', sidOrUsername: sid })).toBe(expectedPipe);
    expect(
      getEphemeralGatekeeperEndpointPath({ platform: 'win32', pid: 42, randomHex: 'deadbeef' })
    ).toBe('\\\\.\\pipe\\void-gatekeeper-ephemeral-42-deadbeef');

    expect(
      getGatekeeperEndpointPath({ platform: 'linux', xdgRuntimeDir: '/run/user/1000', tempDir: '/tmp', uid: 1000 })
    ).toBe('/run/user/1000/void-gatekeeper/gatekeeper.sock');

    expect(
      getGatekeeperEndpointPath({ platform: 'darwin', xdgRuntimeDir: '', tempDir: '/tmp', uid: 501 })
    ).toBe('/tmp/void-gatekeeper-501/gatekeeper.sock');
  });

  it('validates Unix socket directory and file metadata strictly', () => {
    expect(() =>
      validateUnixSocketDirMetadata({ isSymlink: false, isDirectory: true, mode: 0o40700, ownerUid: 1000, expectedUid: 1000 })
    ).not.toThrow();
    expect(() =>
      validateUnixSocketDirMetadata({ isSymlink: true, isDirectory: true, mode: 0o40700, ownerUid: 1000, expectedUid: 1000 })
    ).toThrow(/symlink/i);
    expect(() =>
      validateUnixSocketDirMetadata({ isSymlink: false, isDirectory: true, mode: 0o40755, ownerUid: 1000, expectedUid: 1000 })
    ).toThrow(/permissive/i);
    expect(() =>
      validateUnixSocketDirMetadata({ isSymlink: false, isDirectory: true, mode: 0o40700, ownerUid: 0, expectedUid: 1000 })
    ).toThrow(/owner uid/i);

    expect(() =>
      validateUnixSocketFileMetadata({ isSymlink: false, isSocket: true, mode: 0o140600, ownerUid: 1000, expectedUid: 1000 })
    ).not.toThrow();
    expect(() =>
      validateUnixSocketFileMetadata({ isSymlink: true, isSocket: true, mode: 0o140600, ownerUid: 1000, expectedUid: 1000 })
    ).toThrow(/symlink/i);
    expect(() =>
      validateUnixSocketFileMetadata({ isSymlink: false, isSocket: true, mode: 0o140660, ownerUid: 1000, expectedUid: 1000 })
    ).toThrow(/permissive/i);
  });

  it('fails closed when peer credentials are missing, unverified, or mismatched', () => {
    expect(validatePeerIdentity(null, {}).ok).toBe(false);
    expect(validatePeerIdentity({ pid: 10, verified: false, transport: 'unix-socket' }, {}).ok).toBe(false);
    expect(validatePeerIdentity({ pid: 0, verified: true, transport: 'unix-socket' }, {}).ok).toBe(false);
    expect(
      validatePeerIdentity(
        { pid: 10, uid: 1001, verified: true, transport: 'unix-socket' },
        { checkUid: true, uid: 1000 }
      ).ok
    ).toBe(false);
    expect(
      validatePeerIdentity(
        { pid: 10, sid: 'S-1-5-21-999', verified: true, transport: 'named-pipe' },
        { checkSid: true, sid: 'S-1-5-21-100' }
      ).ok
    ).toBe(false);
    expect(
      validatePeerIdentity(
        { pid: 10, sid: 'S-1-5-21-100', verified: true, transport: 'named-pipe' },
        { checkSid: true, sid: 's-1-5-21-100' }
      ).ok
    ).toBe(true);
  });

  it('rejects connections when verifyPeer fails, throws, or mismatches identity', async () => {
    const endpoint = makeTestEndpoint();
    const onRequest = vi.fn(async () => ({ ok: true }));
    const verifyPeer = vi
      .fn()
      .mockResolvedValueOnce({ pid: 123, sid: 'S-1-5-21-WRONG', verified: true, transport: 'named-pipe' as const })
      .mockRejectedValueOnce(new Error('peer lookup failed'));

    const transport = new NodeSocketTransport({
      endpoint,
      verifyPeer,
      expectedIdentity: { checkSid: true, sid: 'S-1-5-21-RIGHT' },
    });

    await transport.start(onRequest);
    try {
      const resp1 = await sendRaw(endpoint, '{"action":"getpin"}\n');
      expect(JSON.parse(resp1.trim())).toMatchObject({ ok: false, errorMessage: 'Unauthorized' });

      const resp2 = await sendRaw(endpoint, '{"action":"getpin"}\n');
      expect(resp2).toBe('');
      expect(onRequest).not.toHaveBeenCalled();
    } finally {
      await transport.stop();
    }
  });

  it('rejects oversized frames exceeding 64 KB', async () => {
    const endpoint = makeTestEndpoint();
    const onRequest = vi.fn(async () => ({ ok: true }));
    const transport = new NodeSocketTransport({ endpoint });

    await transport.start(onRequest);
    try {
      const huge = `${JSON.stringify({ action: 'getpin', desc: 'A'.repeat(MAX_FRAME_SIZE_BYTES + 128) })}\n`;
      const resp = await sendRaw(endpoint, huge);
      expect(JSON.parse(resp.trim())).toMatchObject({ ok: false, errorMessage: 'Request too large' });
      expect(onRequest).not.toHaveBeenCalled();
    } finally {
      await transport.stop();
    }
  });
});
