import { EventEmitter } from 'events';
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { PassThrough } from 'stream';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { YubiKeyProvisionEvent } from '../core/types';
import {
  classifyYubiKeyProvisionPrompt,
  exportYubiKeyIdentityStub,
  extractYubiKeyIdentityStub,
  listYubiKeyAgeSlots,
  parseYubiKeyListOutput,
  YubiKeyProvisionSession,
} from './yubikeyProvisioner';

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

describe('yubikeyProvisioner', () => {
  it('parses age-plugin-yubikey --list output for classical and hybrid PQ slots', () => {
    const output = [
      '#       Serial: 12345678, Slot: 1',
      '#         Name: Classical Key',
      '#      Created: Thu, 01 Jan 2026 00:00:00 +0000',
      '#   PIN policy: Once',
      '# Touch policy: Always',
      'age1yubikey1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
      '',
      '#       Serial: 12345678, Slot: 2',
      '#         Name: Void PQ',
      '#      Created: Wed, 23 Dec 2026 12:00:00 +0000',
      '#   PIN policy: Once',
      '# Touch policy: Always',
      'age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
    ].join('\n');

    const slots = parseYubiKeyListOutput(output);
    expect(slots).toHaveLength(2);
    expect(slots[0]).toMatchObject({
      serial: '12345678',
      slot: '1',
      name: 'Classical Key',
      isPostQuantum: false,
      pinPolicy: 'once',
      touchPolicy: 'always',
    });
    expect(slots[1]).toMatchObject({
      serial: '12345678',
      slot: '2',
      name: 'Void PQ',
      isPostQuantum: true,
      pinPolicy: 'once',
      touchPolicy: 'always',
    });
  });

  it('extracts matching identity stub block and saves it atomically', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-yk-stub-'));
    tempDirs.push(dir);

    const stubOutput = [
      '#       Serial: 12345678, Slot: 1',
      '# Recipient: age1yubikey1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
      'AGE-PLUGIN-YUBIKEY-1QQQQQQQQ',
      '',
      '#       Serial: 12345678, Slot: 2',
      '# Recipient: age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
      'AGE-PLUGIN-YUBIKEY-1PPPPPPPP',
    ].join('\n');

    const extracted = extractYubiKeyIdentityStub(
      stubOutput,
      'age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    );
    expect(extracted?.stubLine).toBe('AGE-PLUGIN-YUBIKEY-1PPPPPPPP');

    const saved = await exportYubiKeyIdentityStub({
      outputDir: dir,
      serial: '12345678',
      slot: '2',
      recipient: 'age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
      deps: {
        runner: async () => ({ exitCode: 0, stdout: stubOutput, stderr: '' }),
      },
    });
    expect(saved.fileName).toBe('yubikey-12345678-slot-2.agekey');
    const content = await fs.readFile(saved.filePath, 'utf8');
    expect(content).toContain('AGE-PLUGIN-YUBIKEY-1PPPPPPPP');
  });

  it('reports unavailable / disconnected states from listYubiKeyAgeSlots', async () => {
    const missing = await listYubiKeyAgeSlots({
      runner: async () => ({
        exitCode: 1,
        stdout: '',
        stderr: '',
        error: Object.assign(new Error('not found'), { code: 'ENOENT' }),
      }),
    });
    expect(missing).toMatchObject({ available: false, connected: false, slots: [] });

    const unplugged = await listYubiKeyAgeSlots({
      runner: async () => ({
        exitCode: 1,
        stdout: '',
        stderr: 'Error: No YubiKey detected!',
        error: new Error('no yubikey'),
      }),
    });
    expect(unplugged).toMatchObject({ available: true, connected: false, slots: [] });
  });

  it('classifies ANSI-decorated prompts from age-plugin-yubikey --generate with calm Void copy', () => {
    const pin = classifyYubiKeyProvisionPrompt('\u001b[1mEnter PIN for YubiKey (default is 123456):\u001b[0m');
    expect(pin).toMatchObject({ kind: 'prompt-pin', mentionsDefaultPin: true, message: 'Enter your YubiKey PIV PIN' });

    const puk = classifyYubiKeyProvisionPrompt(
      '❌ Your keys will be lost if the PIN and PUK are locked after 3 incorrect tries.\nEnter current PUK (default is 12345678):'
    );
    expect(puk).toMatchObject({
      kind: 'prompt-puk',
      mentionsDefaultPuk: true,
      message: 'Verify your YubiKey PIV PUK',
    });
    expect(puk?.kind === 'prompt-puk' ? puk.detail : '').toContain('12345678');
    expect(puk?.message).not.toContain('❌');

    expect(classifyYubiKeyProvisionPrompt('Enter new PIN (6-8 chars):')).toMatchObject({
      kind: 'prompt-new-pin',
    });

    expect(classifyYubiKeyProvisionPrompt('Repeat new PIN:')).toMatchObject({
      kind: 'prompt-repeat-pin',
    });

    expect(classifyYubiKeyProvisionPrompt('Please touch your YubiKey...')).toMatchObject({
      kind: 'prompt-touch',
    });
  });

  it('drives a full hidden PTY provisioning session through PIN, touch, and stub export', async () => {
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-yk-sess-'));
    tempDirs.push(dir);

    const events: YubiKeyProvisionEvent[] = [];
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    const fakeChild = Object.assign(new EventEmitter(), {
      stdin,
      stdout,
      stderr,
      kill: vi.fn(() => true),
    }) as any;

    const sentInputs: string[] = [];
    stdin.on('data', (chunk: Buffer) => {
      const parsed = JSON.parse(chunk.toString('utf8').trim());
      if (parsed.type === 'input') {
        sentInputs.push(parsed.data);
        if (sentInputs.length === 1) {
          stdout.write(
            `${JSON.stringify({ type: 'output', data: 'Please touch the YubiKey...\n' })}\n`
          );
          setImmediate(() => {
            stdout.write(
              `${JSON.stringify({
                type: 'output',
                data: 'age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l\n',
              })}\n`
            );
            stdout.write(`${JSON.stringify({ type: 'exit', code: 0 })}\n`);
          });
        }
      }
    });

    const session = new YubiKeyProvisionSession({
      gatekeeperIpcPath: '/mock/void-gatekeeper-ipc',
      outputDir: dir,
      name: 'Void PQ',
      onEvent: (ev) => events.push(ev),
      onStubCreated: async () => 'tok-yk-stub',
      spawner: () => fakeChild,
      deps: {
        runner: async (_bin, args) => {
          if (args[0] === '--list') {
            return {
              exitCode: 0,
              stdout: [
                '# Serial: 99887766, Slot: 2',
                '# Name: Void PQ',
                '# PIN policy: Once',
                '# Touch policy: Always',
                'age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
              ].join('\n'),
              stderr: '',
            };
          }
          return {
            exitCode: 0,
            stdout: [
              '# Serial: 99887766, Slot: 2',
              '# Recipient: age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
              'AGE-PLUGIN-YUBIKEY-1ZZZZZZZZ',
            ].join('\n'),
            stderr: '',
          };
        },
      },
    });

    session.start();
    stdout.write(
      `${JSON.stringify({ type: 'output', data: 'Enter PIN for YubiKey (default is 123456): ' })}\n`
    );

    await vi.waitFor(() => {
      expect(events.some((e) => e.type === 'prompt-pin' && e.mentionsDefaultPin)).toBe(true);
    });

    expect(session.respond('123456')).toBe(true);

    await vi.waitFor(() => {
      expect(events.some((e) => e.type === 'completed')).toBe(true);
    });

    expect(events.some((e) => e.type === 'prompt-touch')).toBe(true);
    const completed = events.find((e) => e.type === 'completed');
    expect(completed).toMatchObject({
      type: 'completed',
      recipient: 'age1tagpq1qpzry9x8gf2tvdw0s3jn54khce6mua7l',
      fileToken: 'tok-yk-stub',
    });
  });
});
