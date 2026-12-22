import { EventEmitter } from 'events';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

const mockSpawn = vi.hoisted(() => vi.fn());

vi.mock('child_process', () => ({
  spawn: mockSpawn,
  default: { spawn: mockSpawn },
}));

import {
  ClipboardSecurityManager,
  DEFAULT_ATOMIC_CLIPBOARD_TIMEOUT_MS,
  MACOS_CONCEALED_CLIPBOARD_SCRIPT,
  WINDOWS_CONCEALED_CLIPBOARD_SCRIPT,
  extractSecretField,
  hashClipboardText,
  writeConcealedAtomic,
  ClipboardLike,
} from './clipboardSecurity';

function createMockChild() {
  const child = new EventEmitter() as EventEmitter & {
    stdin: EventEmitter & { end: ReturnType<typeof vi.fn> };
    kill: ReturnType<typeof vi.fn>;
  };
  const stdin = new EventEmitter() as EventEmitter & { end: ReturnType<typeof vi.fn> };
  stdin.end = vi.fn();
  child.stdin = stdin;
  child.kill = vi.fn();
  return child;
}

function createMockClipboard(initialText = '') {
  let content = initialText;
  const mock: ClipboardLike & {
    writeText: ReturnType<typeof vi.fn>;
    readText: ReturnType<typeof vi.fn>;
    clear: ReturnType<typeof vi.fn>;
    writeBuffer: ReturnType<typeof vi.fn>;
    setExternalText: (text: string) => void;
  } = {
    writeText: vi.fn((text: string) => {
      content = text;
    }),
    readText: vi.fn(() => content),
    clear: vi.fn(() => {
      content = '';
    }),
    writeBuffer: vi.fn(),
    setExternalText: (text: string) => {
      content = text;
    },
  };
  return mock;
}

describe('clipboardSecurity', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    mockSpawn.mockReset();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  describe('atomic OS scripts', () => {
    it('Windows script reads UTF-8 stdin and sets all three exclusion flags atomically', () => {
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('[Console]::InputEncoding = [System.Text.Encoding]::UTF8');
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('[Console]::In.ReadToEnd()');
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('System.Windows.Forms.DataObject');
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('[System.Windows.Forms.DataFormats]::UnicodeText');
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('ExcludeClipboardContentFromMonitorProcessing');
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('CanIncludeInClipboardHistory');
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('CanUploadToCloudClipboard');
      expect(WINDOWS_CONCEALED_CLIPBOARD_SCRIPT).toContain('[System.Windows.Forms.Clipboard]::SetDataObject($data, $true)');
    });

    it('macOS JXA script reads UTF-8 stdin and sets NSPasteboard concealed and transient markers atomically', () => {
      expect(MACOS_CONCEALED_CLIPBOARD_SCRIPT).toContain('fileHandleWithStandardInput.readDataToEndOfFile');
      expect(MACOS_CONCEALED_CLIPBOARD_SCRIPT).toContain('NSUTF8StringEncoding');
      expect(MACOS_CONCEALED_CLIPBOARD_SCRIPT).toContain('pb.clearContents');
      expect(MACOS_CONCEALED_CLIPBOARD_SCRIPT).toContain('NSPasteboardTypeString');
      expect(MACOS_CONCEALED_CLIPBOARD_SCRIPT).toContain('org.nspasteboard.ConcealedType');
      expect(MACOS_CONCEALED_CLIPBOARD_SCRIPT).toContain('org.nspasteboard.TransientType');
    });
  });

  describe('writeConcealedAtomic', () => {
    it('spawns powershell.exe on win32 and sends secret strictly via UTF-8 stdin', async () => {
      const child = createMockChild();
      mockSpawn.mockReturnValueOnce(child);

      const secret = 'win-s3cr3t-$var-`tick`';
      const promise = writeConcealedAtomic(secret, 'win32');

      expect(mockSpawn).toHaveBeenCalledWith(
        'powershell.exe',
        ['-NoProfile', '-NonInteractive', '-STA', '-Command', WINDOWS_CONCEALED_CLIPBOARD_SCRIPT],
        { windowsHide: true, stdio: ['pipe', 'ignore', 'ignore'] }
      );
      // Secret must never appear in command-line arguments
      const argsPassed = mockSpawn.mock.calls[0][1] as string[];
      expect(argsPassed.join(' ')).not.toContain(secret);
      expect(child.stdin.end).toHaveBeenCalledWith(secret, 'utf8');

      child.emit('close', 0);
      await expect(promise).resolves.toBe(true);
    });

    it('spawns osascript on darwin and sends secret strictly via UTF-8 stdin', async () => {
      const child = createMockChild();
      mockSpawn.mockReturnValueOnce(child);

      const secret = 'mac-s3cr3t-value';
      const promise = writeConcealedAtomic(secret, 'darwin');

      expect(mockSpawn).toHaveBeenCalledWith(
        'osascript',
        ['-l', 'JavaScript', '-e', MACOS_CONCEALED_CLIPBOARD_SCRIPT],
        { windowsHide: true, stdio: ['pipe', 'ignore', 'ignore'] }
      );
      const argsPassed = mockSpawn.mock.calls[0][1] as string[];
      expect(argsPassed.join(' ')).not.toContain(secret);
      expect(child.stdin.end).toHaveBeenCalledWith(secret, 'utf8');

      child.emit('close', 0);
      await expect(promise).resolves.toBe(true);
    });

    it('returns false without spawning on linux or unsupported platforms', async () => {
      await expect(writeConcealedAtomic('linux-secret', 'linux')).resolves.toBe(false);
      await expect(writeConcealedAtomic('bsd-secret', 'freebsd')).resolves.toBe(false);
      expect(mockSpawn).not.toHaveBeenCalled();
    });

    it('returns false on non-zero exit code, spawn error, or timeout', async () => {
      const childFail = createMockChild();
      mockSpawn.mockReturnValueOnce(childFail);
      const failPromise = writeConcealedAtomic('pw', 'win32');
      childFail.emit('close', 1);
      await expect(failPromise).resolves.toBe(false);

      const childErr = createMockChild();
      mockSpawn.mockReturnValueOnce(childErr);
      const errPromise = writeConcealedAtomic('pw', 'darwin');
      childErr.emit('error', new Error('ENOENT'));
      await expect(errPromise).resolves.toBe(false);

      const childHang = createMockChild();
      mockSpawn.mockReturnValueOnce(childHang);
      const timeoutPromise = writeConcealedAtomic('pw', 'win32');
      vi.advanceTimersByTime(DEFAULT_ATOMIC_CLIPBOARD_TIMEOUT_MS);
      expect(childHang.kill).toHaveBeenCalledTimes(1);
      await expect(timeoutPromise).resolves.toBe(false);
    });
  });

  describe('ClipboardSecurityManager', () => {
    it('uses atomicConcealedWriter on win32 without calling writeBuffer or fallback when readback matches', async () => {
      const clipboard = createMockClipboard();
      const atomicWriter = vi.fn(async (text: string) => {
        clipboard.setExternalText(text);
        return true;
      });
      const manager = new ClipboardSecurityManager(clipboard, 'win32', { atomicConcealedWriter: atomicWriter });

      await manager.write('super-secret', { isSecret: true, purgeDelaySeconds: 15 });

      expect(atomicWriter).toHaveBeenCalledWith('super-secret', 'win32');
      expect(clipboard.writeBuffer).not.toHaveBeenCalled();
      expect(clipboard.writeText).not.toHaveBeenCalled();
      expect(clipboard.readText()).toBe('super-secret');

      vi.advanceTimersByTime(14_999);
      expect(clipboard.clear).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
      expect(manager.hasPendingPurge()).toBe(false);
    });

    it('uses atomicConcealedWriter on darwin without calling writeBuffer', async () => {
      const clipboard = createMockClipboard();
      const atomicWriter = vi.fn(async (text: string) => {
        clipboard.setExternalText(text);
        return true;
      });
      const manager = new ClipboardSecurityManager(clipboard, 'darwin', { atomicConcealedWriter: atomicWriter });

      await manager.write('mac-secret', { isSecret: true });

      expect(atomicWriter).toHaveBeenCalledWith('mac-secret', 'darwin');
      expect(clipboard.writeBuffer).not.toHaveBeenCalled();
      expect(clipboard.writeText).not.toHaveBeenCalled();
    });

    it('falls back to clipboard.writeText when readback does not match atomic write result', async () => {
      const clipboard = createMockClipboard('');
      const atomicWriter = vi.fn(async () => true); // claims success, but clipboard remained empty
      const manager = new ClipboardSecurityManager(clipboard, 'win32', { atomicConcealedWriter: atomicWriter });

      await manager.write('must-not-be-empty', { isSecret: true });

      expect(atomicWriter).toHaveBeenCalledWith('must-not-be-empty', 'win32');
      expect(clipboard.writeText).toHaveBeenCalledWith('must-not-be-empty');
      expect(clipboard.writeBuffer).not.toHaveBeenCalled();
      expect(clipboard.readText()).toBe('must-not-be-empty');
    });

    it('falls back to clipboard.writeText when atomic writer returns false or throws', async () => {
      const clipboardA = createMockClipboard();
      const managerA = new ClipboardSecurityManager(clipboardA, 'linux', {
        atomicConcealedWriter: vi.fn(async () => false),
      });
      await managerA.write('linux-secret', { isSecret: true });
      expect(clipboardA.writeText).toHaveBeenCalledWith('linux-secret');
      expect(clipboardA.writeBuffer).not.toHaveBeenCalled();

      const clipboardB = createMockClipboard();
      const managerB = new ClipboardSecurityManager(clipboardB, 'win32', {
        atomicConcealedWriter: vi.fn(async () => {
          throw new Error('spawn failed');
        }),
      });
      await expect(managerB.write('fallback-secret', { isSecret: true })).resolves.toBeUndefined();
      expect(clipboardB.writeText).toHaveBeenCalledWith('fallback-secret');
      expect(clipboardB.writeBuffer).not.toHaveBeenCalled();
    });

    it('does not call atomic writer or schedule purge for non-secrets', async () => {
      const clipboard = createMockClipboard();
      const atomicWriter = vi.fn(async () => true);
      const manager = new ClipboardSecurityManager(clipboard, 'win32', { atomicConcealedWriter: atomicWriter });

      await manager.write('alice@example.com', { isSecret: false, purgeDelaySeconds: 10 });

      expect(atomicWriter).not.toHaveBeenCalled();
      expect(clipboard.writeText).toHaveBeenCalledWith('alice@example.com');
      expect(clipboard.writeBuffer).not.toHaveBeenCalled();
      expect(manager.hasPendingPurge()).toBe(false);

      vi.advanceTimersByTime(60_000);
      expect(clipboard.clear).not.toHaveBeenCalled();
    });

    it('defaults auto-purge delay to 30 seconds when omitted or non-positive', async () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32', {
        atomicConcealedWriter: vi.fn(async () => false),
      });

      await manager.write('default-delay-secret', { isSecret: true, purgeDelaySeconds: 0 });
      vi.advanceTimersByTime(29_999);
      expect(clipboard.clear).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
    });

    it('stores only SHA-256 hash and not plaintext secret', async () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32', {
        atomicConcealedWriter: vi.fn(async () => false),
      });
      const secret = 'PlaintextShouldNotBeRetained!99';

      await manager.write(secret, { isSecret: true });

      const internalState = Object.values(manager as unknown as Record<string, unknown>);
      expect(internalState).not.toContain(secret);
      expect(internalState).toContain(hashClipboardText(secret));
    });

    it('preserves clipboard if user copied something else before timer fires', async () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32', {
        atomicConcealedWriter: vi.fn(async () => false),
      });

      await manager.write('old-secret', { isSecret: true, purgeDelaySeconds: 10 });
      clipboard.setExternalText('user-copied-note');

      vi.advanceTimersByTime(10_000);
      expect(clipboard.clear).not.toHaveBeenCalled();
      expect(clipboard.readText()).toBe('user-copied-note');
      expect(manager.hasPendingPurge()).toBe(false);
    });

    it('cancels pending purge when overwritten by a non-secret write', async () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32', {
        atomicConcealedWriter: vi.fn(async () => false),
      });

      await manager.write('first-secret', { isSecret: true, purgeDelaySeconds: 10 });
      await manager.write('public-url', { isSecret: false });

      vi.advanceTimersByTime(20_000);
      expect(clipboard.clear).not.toHaveBeenCalled();
      expect(clipboard.readText()).toBe('public-url');
    });

    it('ignores stale async secret writes superseded by a newer write', async () => {
      const clipboard = createMockClipboard();
      let resolveFirst!: (val: boolean) => void;
      const atomicWriter = vi.fn(
        () =>
          new Promise<boolean>((resolve) => {
            resolveFirst = resolve;
          })
      );
      const manager = new ClipboardSecurityManager(clipboard, 'win32', { atomicConcealedWriter: atomicWriter });

      const firstWrite = manager.write('stale-secret', { isSecret: true, purgeDelaySeconds: 5 });
      await manager.write('newer-public-text', { isSecret: false });

      resolveFirst(false);
      await firstWrite;

      expect(clipboard.readText()).toBe('newer-public-text');
      expect(manager.hasPendingPurge()).toBe(false);
      vi.advanceTimersByTime(10_000);
      expect(clipboard.clear).not.toHaveBeenCalled();
    });

    it('purgeIfOwned clears immediately and cancels timer on lock/suspend', async () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32', {
        atomicConcealedWriter: vi.fn(async () => false),
      });

      await manager.write('lock-secret', { isSecret: true, purgeDelaySeconds: 60 });
      expect(manager.purgeIfOwned()).toBe(true);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
      expect(manager.hasPendingPurge()).toBe(false);

      vi.advanceTimersByTime(60_000);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
      expect(manager.purgeIfOwned()).toBe(false);
    });

    it('handles readText error gracefully in purgeIfOwned', async () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32', {
        atomicConcealedWriter: vi.fn(async () => false),
      });

      await manager.write('secret-err', { isSecret: true });
      clipboard.readText.mockImplementation(() => {
        throw new Error('clipboard locked');
      });

      expect(manager.purgeIfOwned()).toBe(false);
      expect(clipboard.clear).not.toHaveBeenCalled();
      expect(manager.hasPendingPurge()).toBe(false);
    });
  });

  describe('extractSecretField', () => {
    it('extracts password directly', () => {
      expect(extractSecretField({ password: 'pw!', metadata: {}, rawBody: '' }, 'password')).toBe('pw!');
    });

    it('extracts username case-insensitively with precedence username > login > user', () => {
      expect(
        extractSecretField(
          { password: 'pw', metadata: { User: 'u', LOGIN: 'l', Username: 'un' }, rawBody: '' },
          'username'
        )
      ).toBe('un');
      expect(
        extractSecretField(
          { password: 'pw', metadata: { user: 'u', Login: 'l' }, rawBody: '' },
          'username'
        )
      ).toBe('l');
      expect(
        extractSecretField({ password: 'pw', metadata: { USER: 'u' }, rawBody: '' }, 'username')
      ).toBe('u');
      expect(extractSecretField({ password: 'pw', metadata: {}, rawBody: '' }, 'username')).toBe('');
    });

    it('extracts totp case-insensitively with precedence totp > otp', () => {
      expect(
        extractSecretField(
          { password: 'pw', metadata: { OTP: '111111', ToTp: '222222' }, rawBody: '' },
          'totp'
        )
      ).toBe('222222');
      expect(
        extractSecretField({ password: 'pw', metadata: { otp: '333333' }, rawBody: '' }, 'totp')
      ).toBe('333333');
      expect(extractSecretField({ password: 'pw', metadata: {}, rawBody: '' }, 'totp')).toBe('');
    });
  });
});
