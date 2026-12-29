import { createCipheriv, createHmac, hkdfSync, randomBytes } from 'crypto';
import { EventEmitter } from 'events';
import { PassThrough } from 'stream';
import { describe, expect, it, vi } from 'vitest';
import {
  decryptAgeStreamPayload,
  decryptWithAgePluginC2sp,
  isPluginOnlyIdentityContent,
  parseAgeFileV1,
  verifyAgeHeaderMac,
  type AgePluginProcess,
} from './ageC2spDecryptor';
import { formatC2spStanza, parseC2spStanzas, type AgePromptRequest } from './agePlugins';

function buildAgeFile(
  plaintext: Uint8Array,
  stanzaType = 'piv-p256',
  stanzaArgs: string[] = ['tag123', 'share456'],
  stanzaBody: Uint8Array = new Uint8Array([1, 2, 3, 4])
): { fileKey: Uint8Array; ciphertext: Uint8Array } {
  const fileKey = new Uint8Array(randomBytes(16));
  const stanzaText = formatC2spStanza(stanzaType, stanzaArgs, stanzaBody);
  const headerForMacStr = `age-encryption.org/v1\n${stanzaText}---`;
  const headerForMac = Buffer.from(headerForMacStr, 'utf8');
  const macKey = Buffer.from(
    hkdfSync('sha256', fileKey, Buffer.alloc(0), Buffer.from('header', 'utf8'), 32)
  );
  const mac = createHmac('sha256', macKey).update(headerForMac).digest();
  const macB64 = mac.toString('base64').replace(/=+$/, '');

  const streamNonce = randomBytes(16);
  const payloadKey = Buffer.from(
    hkdfSync('sha256', fileKey, streamNonce, Buffer.from('payload', 'utf8'), 32)
  );

  const chunks: Buffer[] = [streamNonce];
  const chunkSize = 65_536;
  let offset = 0;
  let chunkIndex = 0n;

  if (plaintext.byteLength === 0) {
    const nonce = Buffer.alloc(12, 0);
    nonce[11] = 0x01;
    const cipher = createCipheriv('chacha20-poly1305', payloadKey, nonce, { authTagLength: 16 });
    const ct = cipher.update(Buffer.alloc(0));
    const final = cipher.final();
    chunks.push(ct, final, cipher.getAuthTag());
  } else {
    while (offset < plaintext.byteLength) {
      const end = Math.min(offset + chunkSize, plaintext.byteLength);
      const isFinal = end >= plaintext.byteLength;
      const nonce = Buffer.alloc(12, 0);
      let c = chunkIndex;
      for (let i = 10; i >= 0; i -= 1) {
        nonce[i] = Number(c & 0xffn);
        c >>= 8n;
      }
      nonce[11] = isFinal ? 0x01 : 0x00;

      const cipher = createCipheriv('chacha20-poly1305', payloadKey, nonce, { authTagLength: 16 });
      const part = Buffer.from(plaintext.buffer, plaintext.byteOffset + offset, end - offset);
      const ct = cipher.update(part);
      const final = cipher.final();
      chunks.push(ct, final, cipher.getAuthTag());

      offset = end;
      chunkIndex += 1n;
    }
  }

  const headerFull = Buffer.from(`${headerForMacStr} ${macB64}\n`, 'utf8');
  return {
    fileKey,
    ciphertext: new Uint8Array(Buffer.concat([headerFull, ...chunks])),
  };
}

class MockPluginProcess extends EventEmitter implements AgePluginProcess {
  stdin = new PassThrough();
  stdout = new PassThrough();
  stderr = new PassThrough();
  receivedStanzas: ReturnType<typeof parseC2spStanzas>['stanzas'] = [];
  killed = false;
  private remainder = '';

  constructor(private readonly onStanza: (stanza: ReturnType<typeof parseC2spStanzas>['stanzas'][number], proc: MockPluginProcess) => void) {
    super();
    this.stdin.on('data', (chunk: Buffer) => {
      this.remainder += chunk.toString('utf8');
      const parsed = parseC2spStanzas(this.remainder, 'yubikey');
      this.remainder = parsed.remainder;
      for (const s of parsed.stanzas) {
        this.receivedStanzas.push(s);
        this.onStanza(s, this);
      }
    });
  }

  kill(): boolean {
    this.killed = true;
    setImmediate(() => this.emit('close', 1));
    return true;
  }

  send(stanza: string): void {
    this.stdout.write(stanza, 'utf8');
  }

  finish(code = 0): void {
    setImmediate(() => this.emit('close', code));
  }
}

describe('ageC2spDecryptor', () => {
  describe('isPluginOnlyIdentityContent', () => {
    it('returns true for AGE-PLUGIN stub files', () => {
      const content = `# created: 2026-12-23\n# public key: age1tagpq1abc\nAGE-PLUGIN-YUBIKEY-1QPZRY9X8\n`;
      expect(isPluginOnlyIdentityContent(content)).toBe(true);
    });

    it('returns false for AGE-SECRET-KEY files or mixed files', () => {
      expect(isPluginOnlyIdentityContent('AGE-SECRET-KEY-PQ-1ABCDEF')).toBe(false);
      expect(
        isPluginOnlyIdentityContent('AGE-PLUGIN-YUBIKEY-1AAA\nAGE-SECRET-KEY-1BBB')
      ).toBe(false);
    });
  });

  describe('parseAgeFileV1 / verifyAgeHeaderMac / decryptAgeStreamPayload', () => {
    it('round-trips 0-byte, small, and multi-chunk (>64 KiB) payloads', () => {
      for (const size of [0, 42, 65_536, 65_536 * 2 + 123]) {
        const plain = size === 0 ? new Uint8Array(0) : new Uint8Array(randomBytes(size));
        const { fileKey, ciphertext } = buildAgeFile(plain);
        const parsed = parseAgeFileV1(ciphertext);
        expect(parsed.stanzas).toHaveLength(1);
        expect(parsed.stanzas[0].type).toBe('piv-p256');
        verifyAgeHeaderMac(fileKey, parsed.headerForMac, parsed.mac);
        const decrypted = decryptAgeStreamPayload(fileKey, parsed.payload);
        expect(Buffer.from(decrypted).equals(Buffer.from(plain))).toBe(true);
      }
    });

    it('rejects tampered header MAC and tampered STREAM ciphertext', () => {
      const plain = Buffer.from('top-secret-vault-value', 'utf8');
      const { fileKey, ciphertext } = buildAgeFile(plain);
      const parsed = parseAgeFileV1(ciphertext);

      const badMac = new Uint8Array(parsed.mac);
      badMac[0] ^= 0xff;
      expect(() => verifyAgeHeaderMac(fileKey, parsed.headerForMac, badMac)).toThrow(/MAC/i);

      const badPayload = new Uint8Array(parsed.payload);
      badPayload[badPayload.length - 1] ^= 0x01;
      expect(() => decryptAgeStreamPayload(fileKey, badPayload)).toThrow(/STREAM/i);
    });
  });

  describe('decryptWithAgePluginC2sp', () => {
    it('handles PIN (request-secret) + Touch (msg) with immediate ok ack and auto-dismiss', async () => {
      const plaintext = Buffer.from('hello from yubikey pq', 'utf8');
      const { fileKey, ciphertext } = buildAgeFile(plaintext, 'mlkem768-p256-tag', ['tagabc'], new Uint8Array([9, 8, 7]));

      const promptsSeen: Array<{ prompt: AgePromptRequest; abortedLater: boolean }> = [];
      let state: 'init' | 'await-pin' | 'await-touch-ack' | 'await-key-ack' = 'init';
      let capturedPin = '';

      const spawnPlugin = vi.fn(() => {
        return new MockPluginProcess((stanza, proc) => {
          if (state === 'init' && stanza.tag === 'done') {
            state = 'await-pin';
            proc.send(formatC2spStanza('request-secret', [], 'Enter PIN for YubiKey'));
          } else if (state === 'await-pin' && stanza.tag === 'ok') {
            capturedPin = stanza.text;
            expect(capturedPin).toBe('654321');
            state = 'await-touch-ack';
            proc.send(formatC2spStanza('msg', [], 'Please touch your YubiKey...'));
          } else if (state === 'await-touch-ack' && stanza.tag === 'ok') {
            // Only after client immediately acks `msg` does plugin send `file-key`.
            state = 'await-key-ack';
            setTimeout(() => {
              proc.send(formatC2spStanza('file-key', ['0'], fileKey));
            }, 15);
          } else if (state === 'await-key-ack' && stanza.tag === 'ok') {
            proc.send(formatC2spStanza('done'));
            proc.finish(0);
          }
        });
      });

      const promptHandler = vi.fn(async (req: AgePromptRequest, sig?: AbortSignal) => {
        const entry = { prompt: req, abortedLater: false };
        promptsSeen.push(entry);
        if (req.kind === 'request-secret') {
          return { accepted: true, secret: '654321' };
        }
        if (req.kind === 'touch') {
          await new Promise<void>((resolve) => {
            sig?.addEventListener('abort', () => {
              entry.abortedLater = true;
              resolve();
            }, { once: true });
          });
        }
        return { accepted: true };
      });

      const decrypted = await decryptWithAgePluginC2sp({
        ciphertext,
        identityFilePath: '/managed/yubikey.agekey',
        readFile: async () => Buffer.from('AGE-PLUGIN-YUBIKEY-1QPZRY9X8\n', 'utf8'),
        spawnPlugin,
        promptHandler,
      });

      expect(Buffer.from(decrypted).toString('utf8')).toBe('hello from yubikey pq');
      expect(promptsSeen[0].prompt.kind).toBe('request-secret');
      expect(promptsSeen[1].prompt.kind).toBe('touch');
      expect(promptsSeen[1].abortedLater).toBe(true);
      expect(spawnPlugin).toHaveBeenCalledWith(
        'age-plugin-yubikey',
        ['--age-plugin=identity-v1'],
        expect.objectContaining({ windowsHide: true })
      );
    });

    it('sends fail and aborts cleanly when user dismisses PIN prompt', async () => {
      const { ciphertext } = buildAgeFile(Buffer.from('secret', 'utf8'));
      let gotFail = false;

      const spawnPlugin = vi.fn(() => {
        return new MockPluginProcess((stanza, proc) => {
          if (stanza.tag === 'done') {
            proc.send(formatC2spStanza('request-secret', [], 'Enter PIN'));
          } else if (stanza.tag === 'fail') {
            gotFail = true;
            proc.send(formatC2spStanza('done'));
            proc.finish(1);
          }
        });
      });

      await expect(
        decryptWithAgePluginC2sp({
          ciphertext,
          identityFilePath: '/managed/yubikey.agekey',
          readFile: async () => Buffer.from('AGE-PLUGIN-YUBIKEY-1QPZRY9X8\n', 'utf8'),
          spawnPlugin,
          promptHandler: async () => ({ accepted: false }),
        })
      ).rejects.toThrow(/cancelled|dismissed/i);

      expect(gotFail).toBe(true);
    });

    it('handles confirm prompt acceptance and plugin error reporting', async () => {
      const { ciphertext } = buildAgeFile(Buffer.from('secret', 'utf8'));
      let step = 0;

      const spawnPlugin = vi.fn(() => {
        return new MockPluginProcess((stanza, proc) => {
          if (step === 0 && stanza.tag === 'done') {
            step = 1;
            proc.send(formatC2spStanza('confirm', [Buffer.from('Yes').toString('base64'), Buffer.from('No').toString('base64')], 'Allow decrypt?'));
          } else if (step === 1 && stanza.tag === 'ok') {
            step = 2;
            proc.send(formatC2spStanza('error', ['recipient', '0'], 'Wrong PIN (2 tries left)'));
          } else if (step === 2 && stanza.tag === 'ok') {
            proc.send(formatC2spStanza('done'));
            proc.finish(0);
          }
        });
      });

      await expect(
        decryptWithAgePluginC2sp({
          ciphertext,
          identityFilePath: '/managed/yubikey.agekey',
          readFile: async () => Buffer.from('AGE-PLUGIN-YUBIKEY-1QPZRY9X8\n', 'utf8'),
          spawnPlugin,
          promptHandler: async (req) => {
            expect(req.kind).toBe('confirm');
            return { accepted: true };
          },
        })
      ).rejects.toThrow(/Wrong PIN/i);
    });

    it('shows synthetic post-PIN touch prompt when plugin stays silent after PIN and auto-dismisses on file-key', async () => {
      const plaintext = Buffer.from('silent post-pin touch', 'utf8');
      const { fileKey, ciphertext } = buildAgeFile(plaintext);
      const promptsSeen: Array<{ prompt: AgePromptRequest; abortedLater: boolean }> = [];
      let state: 'init' | 'await-pin' | 'await-key-ack' = 'init';

      const spawnPlugin = vi.fn(() => {
        return new MockPluginProcess((stanza, proc) => {
          if (state === 'init' && stanza.tag === 'done') {
            state = 'await-pin';
            proc.send(formatC2spStanza('request-secret', [], 'Enter PIN'));
          } else if (state === 'await-pin' && stanza.tag === 'ok') {
            // Plugin silently blocks on YubiKey touch without sending `-> msg`.
            state = 'await-key-ack';
            setTimeout(() => {
              proc.send(formatC2spStanza('file-key', ['0'], fileKey));
            }, 60);
          } else if (state === 'await-key-ack' && stanza.tag === 'ok') {
            proc.send(formatC2spStanza('done'));
            proc.finish(0);
          }
        });
      });

      const decrypted = await decryptWithAgePluginC2sp({
        ciphertext,
        identityFilePath: '/managed/yubikey.agekey',
        postPinTouchDelayMs: 25,
        prePinTouchDelayMs: 200,
        readFile: async () => Buffer.from('AGE-PLUGIN-YUBIKEY-1QPZRY9X8\n', 'utf8'),
        spawnPlugin,
        promptHandler: async (req, sig) => {
          const entry = { prompt: req, abortedLater: false };
          promptsSeen.push(entry);
          if (req.kind === 'request-secret') {
            return { accepted: true, secret: '654321' };
          }
          if (req.kind === 'touch') {
            sig?.addEventListener(
              'abort',
              () => {
                entry.abortedLater = true;
              },
              { once: true }
            );
          }
          return { accepted: true };
        },
      });

      expect(Buffer.from(decrypted).toString('utf8')).toBe('silent post-pin touch');
      expect(promptsSeen).toHaveLength(2);
      expect(promptsSeen[0].prompt.kind).toBe('request-secret');
      expect(promptsSeen[1].prompt).toMatchObject({
        kind: 'touch',
        plugin: 'yubikey',
        afterPinAccepted: true,
      });
      expect(promptsSeen[1].abortedLater).toBe(true);
    });

    it('does not show synthetic post-PIN touch prompt when plugin sends file-key immediately', async () => {
      const plaintext = Buffer.from('fast decrypt', 'utf8');
      const { fileKey, ciphertext } = buildAgeFile(plaintext);
      const kindsSeen: string[] = [];
      let state: 'init' | 'await-pin' | 'await-key-ack' = 'init';

      const spawnPlugin = vi.fn(() => {
        return new MockPluginProcess((stanza, proc) => {
          if (state === 'init' && stanza.tag === 'done') {
            state = 'await-pin';
            proc.send(formatC2spStanza('request-secret', [], 'Enter PIN'));
          } else if (state === 'await-pin' && stanza.tag === 'ok') {
            state = 'await-key-ack';
            proc.send(formatC2spStanza('file-key', ['0'], fileKey));
          } else if (state === 'await-key-ack' && stanza.tag === 'ok') {
            proc.send(formatC2spStanza('done'));
            proc.finish(0);
          }
        });
      });

      const decrypted = await decryptWithAgePluginC2sp({
        ciphertext,
        identityFilePath: '/managed/yubikey.agekey',
        postPinTouchDelayMs: 60,
        prePinTouchDelayMs: 200,
        readFile: async () => Buffer.from('AGE-PLUGIN-YUBIKEY-1QPZRY9X8\n', 'utf8'),
        spawnPlugin,
        promptHandler: async (req) => {
          kindsSeen.push(req.kind);
          if (req.kind === 'request-secret') {
            return { accepted: true, secret: '123456' };
          }
          return { accepted: true };
        },
      });

      expect(Buffer.from(decrypted).toString('utf8')).toBe('fast decrypt');
      expect(kindsSeen).toEqual(['request-secret']);
    });

    it('shows synthetic pre-PIN touch prompt when plugin waits silently without requesting PIN', async () => {
      const plaintext = Buffer.from('cached pin touch', 'utf8');
      const { fileKey, ciphertext } = buildAgeFile(plaintext);
      const promptsSeen: Array<{ prompt: AgePromptRequest; abortedLater: boolean }> = [];
      let state: 'init' | 'await-key-ack' = 'init';

      const spawnPlugin = vi.fn(() => {
        return new MockPluginProcess((stanza, proc) => {
          if (state === 'init' && stanza.tag === 'done') {
            state = 'await-key-ack';
            setTimeout(() => {
              proc.send(formatC2spStanza('file-key', ['0'], fileKey));
            }, 60);
          } else if (state === 'await-key-ack' && stanza.tag === 'ok') {
            proc.send(formatC2spStanza('done'));
            proc.finish(0);
          }
        });
      });

      const decrypted = await decryptWithAgePluginC2sp({
        ciphertext,
        identityFilePath: '/managed/yubikey.agekey',
        postPinTouchDelayMs: 25,
        prePinTouchDelayMs: 25,
        readFile: async () => Buffer.from('AGE-PLUGIN-YUBIKEY-1QPZRY9X8\n', 'utf8'),
        spawnPlugin,
        promptHandler: async (req, sig) => {
          const entry = { prompt: req, abortedLater: false };
          promptsSeen.push(entry);
          if (req.kind === 'touch') {
            sig?.addEventListener(
              'abort',
              () => {
                entry.abortedLater = true;
              },
              { once: true }
            );
          }
          return { accepted: true };
        },
      });

      expect(Buffer.from(decrypted).toString('utf8')).toBe('cached pin touch');
      expect(promptsSeen).toHaveLength(1);
      expect(promptsSeen[0].prompt.kind).toBe('touch');
      expect(promptsSeen[0].prompt.plugin).toBe('yubikey');
      expect(promptsSeen[0].prompt.afterPinAccepted).toBeFalsy();
      expect(promptsSeen[0].abortedLater).toBe(true);
    });

    it('kills plugin process and rejects cleanly when user cancels an active touch prompt', async () => {
      const { ciphertext } = buildAgeFile(Buffer.from('cancel-touch', 'utf8'));
      let procRef: MockPluginProcess | null = null;

      const spawnPlugin = vi.fn(() => {
        procRef = new MockPluginProcess(() => {
          // Stay silent waiting for hardware touch
        });
        return procRef;
      });

      await expect(
        decryptWithAgePluginC2sp({
          ciphertext,
          identityFilePath: '/managed/yubikey.agekey',
          prePinTouchDelayMs: 25,
          readFile: async () => Buffer.from('AGE-PLUGIN-YUBIKEY-1QPZRY9X8\n', 'utf8'),
          spawnPlugin,
          promptHandler: async (req) => {
            if (req.kind === 'touch') {
              setTimeout(() => req.onTouchCancelled?.(), 10);
            }
            return { accepted: true };
          },
        })
      ).rejects.toThrow(/cancelled.*touch/i);

      expect(procRef?.killed).toBe(true);
    });
  });
});
