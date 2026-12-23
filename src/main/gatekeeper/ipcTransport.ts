import { spawn, ChildProcessWithoutNullStreams, execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';
import type { VerifiedPeer } from './peerInfo';

export const MAX_FRAME_SIZE_BYTES = 64 * 1024;

export interface EndpointOptions {
  platform?: NodeJS.Platform;
  sidOrUsername?: string;
  xdgRuntimeDir?: string;
  tempDir?: string;
  uid?: number;
}

export interface EphemeralEndpointOptions extends EndpointOptions {
  pid?: number;
  randomHex?: string;
}

export interface ExpectedPeerIdentity {
  uid?: number;
  sid?: string;
  checkUid?: boolean;
  checkSid?: boolean;
}

export type PeerCredentialVerifier = (
  socket: net.Socket
) => Promise<VerifiedPeer | null> | VerifiedPeer | null;

export interface GatekeeperRequestContext {
  peer?: VerifiedPeer;
  rawPayload: string;
}

export type GatekeeperTransportHandler = (
  ctx: GatekeeperRequestContext
) => Promise<Record<string, unknown>>;

export interface GatekeeperTransport {
  start(onRequest: GatekeeperTransportHandler): Promise<void>;
  stop(): Promise<void>;
  getEndpoint(): string;
  getKind(): 'native-bridge' | 'node-socket';
}

let cachedWindowsSid: string | null = null;

function resolveCurrentWindowsSidOrUsername(): string {
  if (cachedWindowsSid) {
    return cachedWindowsSid;
  }
  try {
    const out = execFileSync('whoami', ['/user', '/fo', 'csv', '/nh'], {
      windowsHide: true,
      timeout: 3000,
      encoding: 'utf-8',
    }).trim();
    const match = out.match(/S-1-\d+(?:-\d+)+/i);
    if (match) {
      cachedWindowsSid = match[0];
      return cachedWindowsSid;
    }
  } catch {
    // Fallback to lowercased username if whoami is unavailable
  }
  return (process.env.USERNAME || os.userInfo().username || 'unknown').trim().toLowerCase();
}

export function hashEndpointIdentity(identity: string): string {
  return crypto.createHash('sha256').update(identity, 'utf-8').digest('hex').slice(0, 16);
}

/**
 * Maximum Unix socket runtime directory length so socket paths stay well under
 * macOS's 104-byte sockaddr_un.sun_path limit (103 chars + NUL).
 * Must match Go's ipc.MaxUnixSocketDirLen identically.
 */
export const MAX_UNIX_SOCKET_DIR_LEN = 64;

/**
 * Deterministic OS-native IPC endpoint path, matching Go's ipc.DefaultEndpoint().
 */
export function getGatekeeperEndpointPath(opts: EndpointOptions = {}): string {
  const platform = opts.platform ?? process.platform;
  if (platform === 'win32') {
    const id = opts.sidOrUsername ?? resolveCurrentWindowsSidOrUsername();
    return `\\\\.\\pipe\\void-gatekeeper-${hashEndpointIdentity(id)}`;
  }
  const uid = opts.uid ?? (typeof process.geteuid === 'function' ? process.geteuid() : 0);
  const xdg = opts.xdgRuntimeDir ?? process.env.XDG_RUNTIME_DIR ?? '';
  const tmp = opts.tempDir ?? os.tmpdir();
  const candidateDir = xdg.trim()
    ? path.posix.join(xdg.trim(), 'void-gatekeeper')
    : path.posix.join(tmp, `void-gatekeeper-${uid}`);
  const dir =
    candidateDir.length > MAX_UNIX_SOCKET_DIR_LEN
      ? path.posix.join('/tmp', `void-gk-${uid}`)
      : candidateDir;
  return path.posix.join(dir, 'gatekeeper.sock');
}

/**
 * Unique ephemeral OS-native IPC endpoint path for --pinentry-only mode,
 * matching Go's ipc.EphemeralEndpoint().
 */
export function getEphemeralGatekeeperEndpointPath(opts: EphemeralEndpointOptions = {}): string {
  const platform = opts.platform ?? process.platform;
  const pid = opts.pid ?? process.pid;
  const randHex = opts.randomHex ?? crypto.randomBytes(4).toString('hex');
  if (platform === 'win32') {
    return `\\\\.\\pipe\\void-gatekeeper-ephemeral-${pid}-${randHex}`;
  }
  const dir = path.posix.dirname(getGatekeeperEndpointPath(opts));
  return path.posix.join(dir, `gk-${pid}-${randHex}.sock`);
}

/**
 * Pure metadata check for Unix socket directories (matches Go's ValidateUnixSocketDirChecks).
 */
export function validateUnixSocketDirMetadata(info: {
  isSymlink: boolean;
  isDirectory: boolean;
  mode: number;
  ownerUid: number;
  expectedUid: number;
}): void {
  if (info.isSymlink) {
    throw new Error('Unauthorized IPC directory: must not be a symlink');
  }
  if (!info.isDirectory) {
    throw new Error('Unauthorized IPC directory: path is not a directory');
  }
  if (info.ownerUid !== info.expectedUid) {
    throw new Error(
      `Unauthorized IPC directory: owner uid ${info.ownerUid} does not match expected uid ${info.expectedUid}`
    );
  }
  if ((info.mode & 0o077) !== 0) {
    throw new Error(
      `Unauthorized IPC directory: permissions ${(info.mode & 0o777).toString(8)} are too permissive (must be 0700)`
    );
  }
}

/**
 * Pure metadata check for Unix socket files (matches Go's ValidateUnixSocketFileChecks).
 */
export function validateUnixSocketFileMetadata(info: {
  isSymlink: boolean;
  isSocket: boolean;
  mode: number;
  ownerUid: number;
  expectedUid: number;
}): void {
  if (info.isSymlink) {
    throw new Error('Unauthorized IPC socket: must not be a symlink');
  }
  if (!info.isSocket) {
    throw new Error('Unauthorized IPC socket: path is not a Unix domain socket');
  }
  if (info.ownerUid !== info.expectedUid) {
    throw new Error(
      `Unauthorized IPC socket: owner uid ${info.ownerUid} does not match expected uid ${info.expectedUid}`
    );
  }
  if ((info.mode & 0o077) !== 0) {
    throw new Error(
      `Unauthorized IPC socket: permissions ${(info.mode & 0o777).toString(8)} are too permissive (must be 0600)`
    );
  }
}

export function ensureSecureUnixSocketDir(dir: string): void {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
  }
  const stat = fs.lstatSync(dir);
  const expectedUid = typeof process.geteuid === 'function' ? process.geteuid() : stat.uid;
  validateUnixSocketDirMetadata({
    isSymlink: stat.isSymbolicLink(),
    isDirectory: stat.isDirectory(),
    mode: stat.mode,
    ownerUid: stat.uid,
    expectedUid,
  });
}

/**
 * Validates verified peer credentials against expected OS identity.
 * Fails closed whenever peer is missing, unverified, or mismatched.
 */
export function validatePeerIdentity(
  peer: VerifiedPeer | undefined | null,
  expected: ExpectedPeerIdentity
): { ok: true } | { ok: false; reason: string } {
  if (!peer) {
    return { ok: false, reason: 'Missing peer credentials' };
  }
  if (!peer.verified) {
    return { ok: false, reason: 'Peer credentials not verified' };
  }
  if (!Number.isInteger(peer.pid) || peer.pid <= 0) {
    return { ok: false, reason: `Invalid peer pid: ${peer.pid}` };
  }
  if (expected.checkUid) {
    if (typeof peer.uid !== 'number') {
      return { ok: false, reason: 'Missing peer uid' };
    }
    if (peer.uid !== expected.uid) {
      return {
        ok: false,
        reason: `Peer uid ${peer.uid} does not match expected uid ${expected.uid}`,
      };
    }
  }
  if (expected.checkSid) {
    const peerSid = (peer.sid || '').trim();
    const expectedSid = (expected.sid || '').trim();
    if (!peerSid) {
      return { ok: false, reason: 'Missing peer sid' };
    }
    if (peerSid.toLowerCase() !== expectedSid.toLowerCase()) {
      return {
        ok: false,
        reason: `Peer sid ${peerSid} does not match expected sid ${expectedSid}`,
      };
    }
  }
  return { ok: true };
}

interface BridgeMessage {
  type?: string;
  endpoint?: string;
  connId?: string;
  peer?: {
    pid?: number;
    uid?: number;
    gid?: number;
    sid?: string;
    verified?: boolean;
    transport?: 'named-pipe' | 'unix-socket' | 'internal';
  };
  payload?: unknown;
}

/**
 * Spawns the bundled Go `void-gatekeeper-ipc` helper binary which enforces
 * kernel-level Named Pipe DACLs + GetNamedPipeClientProcessId (Windows) or
 * 0700/0600 UDS + SO_PEERCRED / LOCAL_PEERPID (Linux/macOS).
 */
export class NativeBridgeTransport implements GatekeeperTransport {
  private readonly bridgeBinaryPath: string;
  private endpoint: string;
  private child: ChildProcessWithoutNullStreams | null = null;
  private stopping = false;

  constructor(bridgeBinaryPath: string, endpoint: string) {
    this.bridgeBinaryPath = bridgeBinaryPath;
    this.endpoint = endpoint;
  }

  public getEndpoint(): string {
    return this.endpoint;
  }

  public getKind(): 'native-bridge' {
    return 'native-bridge';
  }

  public async start(onRequest: GatekeeperTransportHandler): Promise<void> {
    if (this.child) {
      return;
    }
    this.stopping = false;

    const child = spawn(this.bridgeBinaryPath, [`--endpoint=${this.endpoint}`], {
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    this.child = child;

    await new Promise<void>((resolve, reject) => {
      let readySettled = false;
      let stdoutBuf = '';
      let stderrBuf = '';

      const settleResolve = () => {
        if (!readySettled) {
          readySettled = true;
          resolve();
        }
      };
      const settleReject = (err: Error) => {
        if (!readySettled) {
          readySettled = true;
          reject(err);
        }
      };

      const sendResponse = (connId: string, payload: Record<string, unknown>) => {
        if (this.stopping || child.killed || !child.stdin.writable) {
          return;
        }
        try {
          child.stdin.write(`${JSON.stringify({ type: 'response', connId, payload })}\n`);
        } catch {
          // Ignore broken pipe during shutdown
        }
      };

      child.stderr.on('data', (chunk: Buffer) => {
        if (stderrBuf.length < 4096) {
          stderrBuf += chunk.toString('utf-8');
        }
      });

      child.stdout.on('data', (chunk: Buffer) => {
        stdoutBuf += chunk.toString('utf-8');
        let nlIdx = stdoutBuf.indexOf('\n');
        while (nlIdx !== -1) {
          const line = stdoutBuf.slice(0, nlIdx).trim();
          stdoutBuf = stdoutBuf.slice(nlIdx + 1);
          nlIdx = stdoutBuf.indexOf('\n');

          if (!line) continue;
          let msg: BridgeMessage;
          try {
            msg = JSON.parse(line) as BridgeMessage;
          } catch {
            continue;
          }

          if (msg.type === 'ready') {
            if (typeof msg.endpoint === 'string' && msg.endpoint.trim()) {
              this.endpoint = msg.endpoint.trim();
            }
            settleResolve();
            continue;
          }

          if (msg.type === 'request' && typeof msg.connId === 'string') {
            const connId = msg.connId;
            const rawPayload = JSON.stringify(msg.payload ?? {});
            const peer: VerifiedPeer | undefined =
              msg.peer && typeof msg.peer.pid === 'number'
                ? {
                    pid: msg.peer.pid,
                    ...(typeof msg.peer.uid === 'number' ? { uid: msg.peer.uid } : {}),
                    ...(typeof msg.peer.gid === 'number' ? { gid: msg.peer.gid } : {}),
                    ...(typeof msg.peer.sid === 'string' && msg.peer.sid ? { sid: msg.peer.sid } : {}),
                    verified: msg.peer.verified === true,
                    transport: msg.peer.transport || (process.platform === 'win32' ? 'named-pipe' : 'unix-socket'),
                  }
                : undefined;

            onRequest({ peer, rawPayload })
              .then((response) => sendResponse(connId, response))
              .catch((err: unknown) => {
                sendResponse(connId, {
                  ok: false,
                  errorCode: 83886179,
                  errorMessage: err instanceof Error ? err.message : 'Operation cancelled',
                });
              });
          }
        }
      });

      child.once('error', (err) => {
        settleReject(err);
      });

      child.once('exit', (code, signal) => {
        if (this.child === child) {
          this.child = null;
        }
        if (!readySettled) {
          const detail = stderrBuf.trim() || `exit code ${code ?? 'null'} signal ${signal ?? 'null'}`;
          settleReject(new Error(`void-gatekeeper-ipc exited before ready: ${detail}`));
        }
      });
    });
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    const child = this.child;
    this.child = null;
    if (!child) {
      return;
    }

    await new Promise<void>((resolve) => {
      let done = false;
      const finish = () => {
        if (!done) {
          done = true;
          resolve();
        }
      };
      const timer = setTimeout(() => {
        try {
          child.kill();
        } catch {
          // Ignore
        }
        finish();
      }, 1000);

      child.once('exit', () => {
        clearTimeout(timer);
        finish();
      });

      try {
        child.stdin.end();
      } catch {
        // Ignore
      }
      try {
        child.kill();
      } catch {
        clearTimeout(timer);
        finish();
      }
    });
  }
}

export interface NodeSocketTransportOptions {
  endpoint: string;
  verifyPeer?: PeerCredentialVerifier;
  expectedIdentity?: ExpectedPeerIdentity;
  requireVerifiedPeer?: boolean;
  platform?: NodeJS.Platform;
}

/**
 * Node.js OS-native socket fallback (Named Pipe on Windows, 0700 dir + 0600 UDS on Unix).
 * Used when the Go `void-gatekeeper-ipc` helper binary is not yet built (e.g., unit tests / dev).
 * Always fails closed when a PeerCredentialVerifier rejects, throws, or returns mismatched identity.
 */
export class NodeSocketTransport implements GatekeeperTransport {
  private readonly endpoint: string;
  private readonly verifyPeer?: PeerCredentialVerifier;
  private readonly expectedIdentity?: ExpectedPeerIdentity;
  private readonly requireVerifiedPeer: boolean;
  private readonly platform: NodeJS.Platform;
  private server: net.Server | null = null;
  private readonly sockets = new Set<net.Socket>();

  constructor(opts: NodeSocketTransportOptions) {
    this.endpoint = opts.endpoint;
    this.verifyPeer = opts.verifyPeer;
    this.expectedIdentity = opts.expectedIdentity;
    this.requireVerifiedPeer = opts.requireVerifiedPeer ?? Boolean(opts.verifyPeer || opts.expectedIdentity);
    this.platform = opts.platform ?? process.platform;
  }

  public getEndpoint(): string {
    return this.endpoint;
  }

  public getKind(): 'node-socket' {
    return 'node-socket';
  }

  public async start(onRequest: GatekeeperTransportHandler): Promise<void> {
    if (this.server) {
      return;
    }

    if (this.platform !== 'win32') {
      const dir = path.dirname(this.endpoint);
      ensureSecureUnixSocketDir(dir);
      if (fs.existsSync(this.endpoint)) {
        const stat = fs.lstatSync(this.endpoint);
        const expectedUid = typeof process.geteuid === 'function' ? process.geteuid() : stat.uid;
        validateUnixSocketFileMetadata({
          isSymlink: stat.isSymbolicLink(),
          isSocket: stat.isSocket(),
          mode: stat.mode,
          ownerUid: stat.uid,
          expectedUid,
        });
        fs.unlinkSync(this.endpoint);
      }
    }

    await new Promise<void>((resolve, reject) => {
      const server = net.createServer((socket) => {
        this.handleConnection(socket, onRequest).catch(() => {
          if (!socket.destroyed) {
            socket.destroy();
          }
        });
      });

      server.once('error', reject);
      server.listen(this.endpoint, () => {
        server.removeListener('error', reject);
        if (this.platform !== 'win32') {
          try {
            fs.chmodSync(this.endpoint, 0o600);
          } catch (err) {
            server.close(() => reject(err));
            return;
          }
        }
        this.server = server;
        resolve();
      });
    });
  }

  public async stop(): Promise<void> {
    const srv = this.server;
    this.server = null;

    if (srv) {
      for (const sock of this.sockets) {
        sock.destroy();
      }
      this.sockets.clear();
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
      });
    }

    if (this.platform !== 'win32') {
      try {
        if (fs.existsSync(this.endpoint)) {
          fs.unlinkSync(this.endpoint);
        }
      } catch {
        // Ignore cleanup errors on shutdown
      }
    }
  }

  private async handleConnection(
    socket: net.Socket,
    onRequest: GatekeeperTransportHandler
  ): Promise<void> {
    this.sockets.add(socket);
    socket.once('close', () => {
      this.sockets.delete(socket);
    });
    socket.on('error', () => {
      // Ignore client disconnects
    });

    // Pause socket while awaiting async peer verification so early frames are not lost
    // and unauthenticated peers cannot flood buffers.
    socket.pause();

    let peer: VerifiedPeer | undefined;

    if (this.verifyPeer) {
      try {
        const result = await this.verifyPeer(socket);
        if (!result) {
          socket.destroy();
          return;
        }
        peer = result;
      } catch {
        socket.destroy();
        return;
      }
    }

    if (this.requireVerifiedPeer) {
      const check = validatePeerIdentity(peer, this.expectedIdentity ?? {});
      if (!check.ok) {
        if (!socket.destroyed) {
          socket.end(
            `${JSON.stringify({ ok: false, errorCode: 83886179, errorMessage: 'Unauthorized' })}\n`
          );
          socket.resume();
        }
        return;
      }
    }

    if (socket.destroyed) {
      return;
    }

    let buffer = '';
    let handled = false;

    const writeResponse = (res: Record<string, unknown>) => {
      if (!socket.destroyed) {
        socket.write(`${JSON.stringify(res)}\n`);
        socket.end();
      }
    };

    socket.on('data', (chunk: Buffer) => {
      if (handled) return;
      buffer += chunk.toString('utf-8');
      const nlIndex = buffer.indexOf('\n');
      if (nlIndex === -1) {
        if (Buffer.byteLength(buffer, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
          handled = true;
          writeResponse({ ok: false, errorCode: 83886179, errorMessage: 'Request too large' });
        }
        return;
      }

      handled = true;
      const line = buffer.slice(0, nlIndex).trim();
      buffer = '';

      if (Buffer.byteLength(line, 'utf-8') > MAX_FRAME_SIZE_BYTES) {
        writeResponse({ ok: false, errorCode: 83886179, errorMessage: 'Request too large' });
        return;
      }

      onRequest({ peer, rawPayload: line })
        .then(writeResponse)
        .catch((err: unknown) => {
          writeResponse({
            ok: false,
            errorCode: 83886179,
            errorMessage: err instanceof Error ? err.message : 'Operation cancelled',
          });
        });
    });

    socket.resume();
  }
}
