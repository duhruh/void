import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import {
  ClipboardSecurityManager,
  extractSecretField,
  getConcealedFormats,
  hashClipboardText,
  ClipboardLike,
} from './clipboardSecurity';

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
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  describe('getConcealedFormats', () => {
    it('returns Windows exclusion DWORD markers', () => {
      const formats = getConcealedFormats('win32');
      expect(formats).toEqual([
        { format: 'ExcludeClipboardContentFromMonitorProcessing', buffer: Buffer.from([1, 0, 0, 0]) },
        { format: 'CanIncludeInClipboardHistory', buffer: Buffer.alloc(4, 0) },
        { format: 'CanUploadToCloudClipboard', buffer: Buffer.alloc(4, 0) },
      ]);
    });

    it('returns macOS NSPasteboard concealed and transient markers', () => {
      const formats = getConcealedFormats('darwin');
      expect(formats).toEqual([
        { format: 'org.nspasteboard.ConcealedType', buffer: Buffer.alloc(0) },
        { format: 'org.nspasteboard.TransientType', buffer: Buffer.alloc(0) },
      ]);
    });

    it('returns Linux KDE password manager hint marker', () => {
      const formats = getConcealedFormats('linux');
      expect(formats).toEqual([
        { format: 'x-kde-passwordManagerHint', buffer: Buffer.from('secret', 'utf8') },
      ]);
    });

    it('returns an empty list for unsupported platforms', () => {
      expect(getConcealedFormats('freebsd')).toEqual([]);
    });
  });

  describe('ClipboardSecurityManager', () => {
    it('writes Windows concealed flags and auto-purges after delay', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32');

      manager.write('super-secret', { isSecret: true, purgeDelaySeconds: 15 });

      expect(clipboard.writeText).toHaveBeenCalledWith('super-secret');
      expect(clipboard.writeBuffer).toHaveBeenCalledTimes(3);
      expect(clipboard.writeBuffer).toHaveBeenCalledWith(
        'ExcludeClipboardContentFromMonitorProcessing',
        Buffer.from([1, 0, 0, 0])
      );
      expect(clipboard.writeBuffer).toHaveBeenCalledWith(
        'CanIncludeInClipboardHistory',
        Buffer.alloc(4, 0)
      );
      expect(clipboard.writeBuffer).toHaveBeenCalledWith(
        'CanUploadToCloudClipboard',
        Buffer.alloc(4, 0)
      );

      vi.advanceTimersByTime(14_999);
      expect(clipboard.clear).not.toHaveBeenCalled();

      vi.advanceTimersByTime(1);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
      expect(manager.hasPendingPurge()).toBe(false);
    });

    it('writes macOS concealed and transient markers', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'darwin');

      manager.write('mac-secret', { isSecret: true });

      expect(clipboard.writeText).toHaveBeenCalledWith('mac-secret');
      expect(clipboard.writeBuffer).toHaveBeenCalledTimes(2);
      expect(clipboard.writeBuffer).toHaveBeenCalledWith('org.nspasteboard.ConcealedType', Buffer.alloc(0));
      expect(clipboard.writeBuffer).toHaveBeenCalledWith('org.nspasteboard.TransientType', Buffer.alloc(0));
    });

    it('writes Linux KDE password manager hint marker', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'linux');

      manager.write('linux-secret', { isSecret: true });

      expect(clipboard.writeText).toHaveBeenCalledWith('linux-secret');
      expect(clipboard.writeBuffer).toHaveBeenCalledTimes(1);
      expect(clipboard.writeBuffer).toHaveBeenCalledWith(
        'x-kde-passwordManagerHint',
        Buffer.from('secret', 'utf8')
      );
    });

    it('does not write concealed markers or schedule purge for non-secrets', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32');

      manager.write('alice@example.com', { isSecret: false, purgeDelaySeconds: 10 });

      expect(clipboard.writeText).toHaveBeenCalledWith('alice@example.com');
      expect(clipboard.writeBuffer).not.toHaveBeenCalled();
      expect(manager.hasPendingPurge()).toBe(false);

      vi.advanceTimersByTime(60_000);
      expect(clipboard.clear).not.toHaveBeenCalled();
    });

    it('defaults auto-purge delay to 30 seconds when omitted or non-positive', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32');

      manager.write('default-delay-secret', { isSecret: true, purgeDelaySeconds: 0 });
      vi.advanceTimersByTime(29_999);
      expect(clipboard.clear).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
    });

    it('stores only SHA-256 hash and not plaintext secret', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32');
      const secret = 'PlaintextShouldNotBeRetained!99';

      manager.write(secret, { isSecret: true });

      const internalState = Object.values(manager as unknown as Record<string, unknown>);
      expect(internalState).not.toContain(secret);
      expect(internalState).toContain(hashClipboardText(secret));
    });

    it('preserves clipboard if user copied something else before timer fires', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32');

      manager.write('old-secret', { isSecret: true, purgeDelaySeconds: 10 });
      clipboard.setExternalText('user-copied-note');

      vi.advanceTimersByTime(10_000);
      expect(clipboard.clear).not.toHaveBeenCalled();
      expect(clipboard.readText()).toBe('user-copied-note');
      expect(manager.hasPendingPurge()).toBe(false);
    });

    it('cancels pending purge when overwritten by a non-secret write', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32');

      manager.write('first-secret', { isSecret: true, purgeDelaySeconds: 10 });
      manager.write('public-url', { isSecret: false });

      vi.advanceTimersByTime(20_000);
      expect(clipboard.clear).not.toHaveBeenCalled();
      expect(clipboard.readText()).toBe('public-url');
    });

    it('purgeIfOwned clears immediately and cancels timer on lock/suspend', () => {
      const clipboard = createMockClipboard();
      const manager = new ClipboardSecurityManager(clipboard, 'win32');

      manager.write('lock-secret', { isSecret: true, purgeDelaySeconds: 60 });
      expect(manager.purgeIfOwned()).toBe(true);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
      expect(manager.hasPendingPurge()).toBe(false);

      // Subsequent timer window does not clear again
      vi.advanceTimersByTime(60_000);
      expect(clipboard.clear).toHaveBeenCalledTimes(1);
      expect(manager.purgeIfOwned()).toBe(false);
    });

    it('handles writeBuffer failures and missing writeBuffer gracefully', () => {
      const throwingClipboard = createMockClipboard();
      throwingClipboard.writeBuffer.mockImplementationOnce(() => {
        throw new Error('unsupported format');
      });
      const managerA = new ClipboardSecurityManager(throwingClipboard, 'win32');
      expect(() => managerA.write('secret-a', { isSecret: true })).not.toThrow();
      expect(throwingClipboard.writeBuffer).toHaveBeenCalledTimes(3);

      const minimalClipboard: ClipboardLike = {
        writeText: vi.fn(),
        readText: vi.fn(() => 'secret-b'),
        clear: vi.fn(),
      };
      const managerB = new ClipboardSecurityManager(minimalClipboard, 'darwin');
      expect(() => managerB.write('secret-b', { isSecret: true })).not.toThrow();
      expect(managerB.purgeIfOwned()).toBe(true);
      expect(minimalClipboard.clear).toHaveBeenCalledTimes(1);
    });

    it('handles readText error gracefully in purgeIfOwned', () => {
      const clipboard = createMockClipboard();
      clipboard.readText.mockImplementation(() => {
        throw new Error('clipboard locked');
      });
      const manager = new ClipboardSecurityManager(clipboard, 'win32');

      manager.write('secret-err', { isSecret: true });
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
