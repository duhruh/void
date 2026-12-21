import * as crypto from 'crypto';
import * as fs from 'fs';
import * as net from 'net';
import * as path from 'path';

export interface PinentryRequest {
  action: 'getpin' | 'confirm' | 'message';
  title: string;
  desc: string;
  prompt: string;
  error: string;
  okLabel: string;
  cancelLabel: string;
  notOkLabel: string;
  repeatPrompt: string;
  repeatError: string;
  qualityBar: string;
  keyInfo: string;
}

export interface PinentryResponse {
  ok: boolean;
  pin?: string;
  errorCode?: number;
  errorMessage?: string;
}

interface RawIpcMessage extends Partial<Omit<PinentryRequest, 'action'>> {
  token?: string;
  action?: 'getpin' | 'confirm' | 'message' | 'shutdown';
}

export interface PinentryServerOptions {
  runtimeFilePath: string;
  onPrompt: (req: PinentryRequest) => Promise<PinentryResponse>;
  onShutdown?: () => void;
}

function tokensEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf-8');
  const bufB = Buffer.from(b, 'utf-8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export class PinentryServer {
  private server: net.Server | null = null;
  private token = '';
  private port = 0;
  private readonly runtimeFilePath: string;
  private readonly onPrompt: (req: PinentryRequest) => Promise<PinentryResponse>;
  private readonly onShutdown?: () => void;
  private queue: Promise<void> = Promise.resolve();

  constructor(options: PinentryServerOptions) {
    this.runtimeFilePath = options.runtimeFilePath;
    this.onPrompt = options.onPrompt;
    this.onShutdown = options.onShutdown;
  }

  public getRuntimeFilePath(): string {
    return this.runtimeFilePath;
  }

  public getPort(): number {
    return this.port;
  }

  public async start(): Promise<void> {
    if (this.server) {
      return;
    }
    this.token = crypto.randomBytes(32).toString('hex');

    await new Promise<void>((resolve, reject) => {
      const server = net.createServer((socket) => {
        this.handleConnection(socket);
      });
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', reject);
        const addr = server.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('Failed to bind pinentry IPC server'));
          return;
        }
        this.port = addr.port;
        this.server = server;
        resolve();
      });
    });

    const dir = path.dirname(this.runtimeFilePath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    const tmpFile = `${this.runtimeFilePath}.tmp`;
    const payload = JSON.stringify({
      port: this.port,
      token: this.token,
      pid: process.pid,
    });
    fs.writeFileSync(tmpFile, payload, { encoding: 'utf-8', mode: 0o600 });
    fs.renameSync(tmpFile, this.runtimeFilePath);
  }

  public async stop(): Promise<void> {
    const srv = this.server;
    this.server = null;
    this.port = 0;

    if (srv) {
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
      });
    }

    try {
      if (fs.existsSync(this.runtimeFilePath)) {
        fs.unlinkSync(this.runtimeFilePath);
      }
    } catch {
      // Ignore cleanup errors on exit
    }
  }

  private handleConnection(socket: net.Socket): void {
    let buffer = '';
    let handled = false;

    const writeResponse = (res: PinentryResponse) => {
      if (!socket.destroyed) {
        socket.write(`${JSON.stringify(res)}\n`);
        socket.end();
      }
    };

    socket.on('data', (chunk) => {
      if (handled) return;
      buffer += chunk.toString('utf-8');
      const nlIndex = buffer.indexOf('\n');
      if (nlIndex === -1) {
        if (buffer.length > 1024 * 64) {
          handled = true;
          writeResponse({ ok: false, errorCode: 83886179, errorMessage: 'Request too large' });
        }
        return;
      }

      handled = true;
      const line = buffer.slice(0, nlIndex).trim();
      buffer = '';

      let msg: RawIpcMessage;
      try {
        msg = JSON.parse(line);
      } catch {
        writeResponse({ ok: false, errorCode: 83886179, errorMessage: 'Invalid JSON' });
        return;
      }

      if (!msg.token || !tokensEqual(msg.token, this.token)) {
        writeResponse({ ok: false, errorCode: 83886179, errorMessage: 'Unauthorized' });
        return;
      }

      if (msg.action === 'shutdown') {
        writeResponse({ ok: true });
        if (this.onShutdown) {
          setImmediate(() => this.onShutdown?.());
        }
        return;
      }

      if (msg.action !== 'getpin' && msg.action !== 'confirm' && msg.action !== 'message') {
        writeResponse({ ok: false, errorCode: 536871187, errorMessage: 'Unknown action' });
        return;
      }

      const req: PinentryRequest = {
        action: msg.action,
        title: msg.title || '',
        desc: msg.desc || '',
        prompt: msg.prompt || '',
        error: msg.error || '',
        okLabel: msg.okLabel || '',
        cancelLabel: msg.cancelLabel || '',
        notOkLabel: msg.notOkLabel || '',
        repeatPrompt: msg.repeatPrompt || '',
        repeatError: msg.repeatError || '',
        qualityBar: msg.qualityBar || '',
        keyInfo: msg.keyInfo || '',
      };

      // Serialize prompts so concurrent gpg calls don't clobber each other
      this.queue = this.queue
        .then(async () => {
          try {
            const response = await this.onPrompt(req);
            writeResponse(response);
          } catch (err: any) {
            writeResponse({
              ok: false,
              errorCode: 83886179,
              errorMessage: err?.message || 'Operation cancelled',
            });
          }
        })
        .catch(() => {
          // Keep queue alive on unexpected errors
        });
    });

    socket.on('error', () => {
      // Ignore client disconnects
    });
  }
}
