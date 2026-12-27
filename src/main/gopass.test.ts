import { describe, it, expect, vi, beforeEach } from 'vitest';
import { spawn } from 'child_process';
import {
  setGopassPath,
  getGopassPath,
  parseSecret,
  executeGopass,
  listSecrets,
  showSecret,
  insertSecret,
  deleteSecret,
  mergeSecrets,
  moveSecret,
  moveSecrets,
  syncSecrets,
  generatePassword
} from './gopass';

// Mock child_process
vi.mock('child_process', () => {
  const mockSpawnFn = vi.fn();
  return {
    spawn: mockSpawnFn,
    default: {
      spawn: mockSpawnFn
    }
  };
});

describe('gopass CLI wrapper', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    setGopassPath('gopass');
  });

  describe('path settings', () => {
    it('should set and get custom gopass path', () => {
      setGopassPath('/custom/path/to/gopass');
      expect(getGopassPath()).toBe('/custom/path/to/gopass');
    });
  });

  describe('parseSecret', () => {
    it('should parse simple password only', () => {
      const output = 'mypassword123';
      const parsed = parseSecret(output);
      expect(parsed.password).toBe('mypassword123');
      expect(parsed.metadata).toEqual({});
      expect(parsed.rawBody).toBe('');
    });

    it('should parse password and simple metadata keys', () => {
      const output = 'secretpass\nusername: admin\nurl: https://example.com';
      const parsed = parseSecret(output);
      expect(parsed.password).toBe('secretpass');
      expect(parsed.metadata).toEqual({
        username: 'admin',
        url: 'https://example.com'
      });
      expect(parsed.rawBody).toBe('');
    });

    it('should parse password, metadata keys, and raw body lines', () => {
      const output = 'secretpass\nusername: admin\nport: 5432\nsome other custom comments\nline 2 of comments';
      const parsed = parseSecret(output);
      expect(parsed.password).toBe('secretpass');
      expect(parsed.metadata).toEqual({
        username: 'admin',
        port: '5432'
      });
      expect(parsed.rawBody).toBe('some other custom comments\nline 2 of comments');
    });

    it('should capture bare otpauth://totp/ URIs into totpUri without mangling metadata', () => {
      const output =
        'secretpass\nusername: alice\notpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\nhttps://github.com\nnotes line';
      const parsed = parseSecret(output);
      expect(parsed.metadata).toEqual({ username: 'alice' });
      expect(parsed.totpUri).toContain('otpauth://totp/');
      expect(parsed.totpUri).toContain('secret=JBSWY3DPEHPK3PXP');
      expect(parsed.rawBody).toBe('https://github.com\nnotes line');
    });

    it('should recover legacy mangled otpauth metadata and totp metadata', () => {
      const mangled = parseSecret('pwd\notpauth: //totp/Acme:a?secret=JBSWY3DPEHPK3PXP');
      expect(mangled.totpUri).toContain('secret=JBSWY3DPEHPK3PXP');
      expect(mangled.metadata).toEqual({});

      const legacyMeta = parseSecret('pwd\ntotp: JBSW Y3DP EHPK 3PXP');
      expect(legacyMeta.totpUri).toContain('secret=JBSWY3DPEHPK3PXP');
      expect(legacyMeta.metadata).toEqual({});
    });

    it('should leave otpauth://hotp/ untouched in rawBody', () => {
      const output = 'pwd\notpauth://hotp/Legacy:a?secret=JBSWY3DPEHPK3PXP&counter=1';
      const parsed = parseSecret(output);
      expect(parsed.totpUri).toBeUndefined();
      expect(parsed.metadata).toEqual({});
      expect(parsed.rawBody).toBe('otpauth://hotp/Legacy:a?secret=JBSWY3DPEHPK3PXP&counter=1');
    });
  });

  describe('executeGopass', () => {
    it('should resolve output on exit code 0', async () => {
      const mockChild = {
        stdout: { on: vi.fn((event, cb) => cb(Buffer.from('hello world'))) },
        stderr: { on: vi.fn() },
        on: vi.fn((event, cb) => {
          if (event === 'close') cb(0);
        }),
        stdin: { write: vi.fn(), end: vi.fn() }
      };
      vi.mocked(spawn).mockReturnValue(mockChild as any);

      const result = await executeGopass(['version']);
      expect(result).toBe('hello world');
      expect(spawn).toHaveBeenCalledWith('gopass', ['version'], expect.any(Object));
    });

    it('should reject on non-zero exit code', async () => {
      const mockChild = {
        stdout: { on: vi.fn() },
        stderr: { on: vi.fn((event, cb) => cb(Buffer.from('failed to execute'))) },
        on: vi.fn((event, cb) => {
          if (event === 'close') cb(1);
        })
      };
      vi.mocked(spawn).mockReturnValue(mockChild as any);

      await expect(executeGopass(['show', 'invalid'])).rejects.toThrow('gopass exited with code 1. Error: failed to execute');
    });
  });

  describe('gopass command wrappers', () => {
    // Helper to mock successful spawn
    function mockSpawnSuccess(output: string) {
      const mockChild = {
        stdout: { on: vi.fn((event, cb) => cb(Buffer.from(output))) },
        stderr: { on: vi.fn() },
        on: vi.fn((event, cb) => {
          if (event === 'close') cb(0);
        }),
        stdin: { write: vi.fn(), end: vi.fn() }
      };
      vi.mocked(spawn).mockReturnValue(mockChild as any);
    }

    it('listSecrets should return array of paths', async () => {
      mockSpawnSuccess('path/to/sec1\npath/to/sec2\n');
      const list = await listSecrets();
      expect(list).toEqual(['path/to/sec1', 'path/to/sec2']);
      expect(spawn).toHaveBeenCalledWith('gopass', ['list', '--flat'], expect.any(Object));
    });

    it('showSecret should parse and return secret data', async () => {
      mockSpawnSuccess('pwd123\nusername: user1');
      const secret = await showSecret('my/path');
      expect(secret.password).toBe('pwd123');
      expect(secret.metadata).toEqual({ username: 'user1' });
      expect(spawn).toHaveBeenCalledWith('gopass', ['show', '--unsafe', '--noparsing', 'my/path'], expect.any(Object));
    });

    it('insertSecret should send formatted stdin', async () => {
      const mockStdinWrite = vi.fn();
      const mockStdinEnd = vi.fn();
      const mockChild = {
        stdout: { on: vi.fn() },
        stderr: { on: vi.fn() },
        on: vi.fn((event, cb) => {
          if (event === 'close') cb(0);
        }),
        stdin: { write: mockStdinWrite, end: mockStdinEnd }
      };
      vi.mocked(spawn).mockReturnValue(mockChild as any);

      await insertSecret('my/path', 'newpwd', { user: 'bob' }, 'some notes');
      expect(mockStdinWrite).toHaveBeenCalledWith('newpwd\nuser: bob\nsome notes');
      expect(spawn).toHaveBeenCalledWith('gopass', ['insert', '--force', 'my/path'], expect.any(Object));
    });

    it('insertSecret should serialize totpUri as a bare otpauth:// line', async () => {
      const mockStdinWrite = vi.fn();
      const mockStdinEnd = vi.fn();
      const mockChild = {
        stdout: { on: vi.fn() },
        stderr: { on: vi.fn() },
        on: vi.fn((event, cb) => {
          if (event === 'close') cb(0);
        }),
        stdin: { write: mockStdinWrite, end: mockStdinEnd }
      };
      vi.mocked(spawn).mockReturnValue(mockChild as any);

      const totpUri = 'otpauth://totp/GitHub:bob?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
      await insertSecret('my/path', 'newpwd', { user: 'bob' }, 'some notes', totpUri);
      expect(mockStdinWrite).toHaveBeenCalledWith(`newpwd\nuser: bob\n${totpUri}\nsome notes`);
    });

    it('deleteSecret should run rm command', async () => {
      mockSpawnSuccess('');
      await deleteSecret('my/path');
      expect(spawn).toHaveBeenCalledWith('gopass', ['rm', '--force', 'my/path'], expect.any(Object));
    });

    it('moveSecret should run mv command with optional --force', async () => {
      mockSpawnSuccess('');
      await moveSecret('old/path', 'new/path');
      expect(spawn).toHaveBeenCalledWith('gopass', ['mv', 'old/path', 'new/path'], expect.any(Object));

      await moveSecret('old/path', 'new/path', true);
      expect(spawn).toHaveBeenCalledWith('gopass', ['mv', '--force', 'old/path', 'new/path'], expect.any(Object));
    });

    it('moveSecrets should move sequentially and collect partial failures', async () => {
      let callCount = 0;
      vi.mocked(spawn).mockImplementation((() => {
        callCount += 1;
        const shouldFail = callCount === 2;
        return {
          stdout: { on: vi.fn() },
          stderr: {
            on: vi.fn((event: string, cb: (buf: Buffer) => void) => {
              if (shouldFail && event === 'data') cb(Buffer.from('permission denied'));
            }),
          },
          on: vi.fn((event: string, cb: (code: number) => void) => {
            if (event === 'close') cb(shouldFail ? 1 : 0);
          }),
          stdin: { write: vi.fn(), end: vi.fn() },
        };
      }) as any);

      const result = await moveSecrets([
        { from: 'a/one', to: 'b/one' },
        { from: 'a/two', to: 'b/two' },
        { from: 'a/three', to: 'b/three' },
      ]);

      expect(result.moved).toEqual([
        { from: 'a/one', to: 'b/one' },
        { from: 'a/three', to: 'b/three' },
      ]);
      expect(result.failed).toHaveLength(1);
      expect(result.failed[0].from).toBe('a/two');
      expect(result.failed[0].error).toContain('permission denied');
    });

    describe('mergeSecrets', () => {
      it('writes destination with totpUri first and deletes source when deleteSource is true', async () => {
        const calls: Array<{ args: string[]; stdin?: string }> = [];
        vi.mocked(spawn).mockImplementation((_cmd: any, args: any) => {
          const entry: { args: string[]; stdin?: string } = { args };
          calls.push(entry);
          return {
            stdout: { on: vi.fn() },
            stderr: { on: vi.fn() },
            on: vi.fn((event, cb) => {
              if (event === 'close') cb(0);
            }),
            stdin: {
              write: vi.fn((data: string) => { entry.stdin = data; }),
              end: vi.fn(),
            },
          } as any;
        });

        const totpUri = 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
        const result = await mergeSecrets({
          destinationPath: 'websites/github.com/alice',
          sourcePath: 'totp/github/alice',
          password: 'real-password',
          metadata: { username: 'alice' },
          rawBody: 'notes',
          totpUri,
          deleteSource: true,
        });

        expect(result).toEqual({
          destinationPath: 'websites/github.com/alice',
          sourcePath: 'totp/github/alice',
          deletedSource: true,
        });
        expect(calls.map((c) => c.args)).toEqual([
          ['insert', '--force', 'websites/github.com/alice'],
          ['rm', '--force', 'totp/github/alice'],
        ]);
        expect(calls[0].stdin).toBe(`real-password\nusername: alice\n${totpUri}\nnotes`);
      });

      it('skips deleting source when deleteSource is false', async () => {
        const calls: string[][] = [];
        vi.mocked(spawn).mockImplementation((_cmd: any, args: any) => {
          calls.push(args);
          return {
            stdout: { on: vi.fn() },
            stderr: { on: vi.fn() },
            on: vi.fn((event, cb) => {
              if (event === 'close') cb(0);
            }),
            stdin: { write: vi.fn(), end: vi.fn() },
          } as any;
        });

        const result = await mergeSecrets({
          destinationPath: 'websites/github.com/alice',
          sourcePath: 'totp/github/alice',
          password: 'real-password',
          metadata: {},
          rawBody: '',
          deleteSource: false,
        });

        expect(result).toEqual({
          destinationPath: 'websites/github.com/alice',
          sourcePath: 'totp/github/alice',
          deletedSource: false,
        });
        expect(calls).toEqual([['insert', '--force', 'websites/github.com/alice']]);
      });

      it('does not delete source when saving destination fails', async () => {
        const calls: string[][] = [];
        vi.mocked(spawn).mockImplementation((_cmd: any, args: any) => {
          calls.push(args);
          return {
            stdout: { on: vi.fn() },
            stderr: {
              on: vi.fn((event, cb) => {
                if (event === 'data') cb(Buffer.from('write failed'));
              }),
            },
            on: vi.fn((event, cb) => {
              if (event === 'close') cb(1);
            }),
            stdin: { write: vi.fn(), end: vi.fn() },
          } as any;
        });

        await expect(
          mergeSecrets({
            destinationPath: 'websites/github.com/alice',
            sourcePath: 'totp/github/alice',
            password: 'real-password',
            metadata: {},
            rawBody: '',
            deleteSource: true,
          })
        ).rejects.toThrow('write failed');

        expect(calls).toEqual([['insert', '--force', 'websites/github.com/alice']]);
      });

      it('returns deletedSource false with deleteError when delete fails after save', async () => {
        let callIndex = 0;
        vi.mocked(spawn).mockImplementation(() => {
          const isDelete = callIndex++ === 1;
          return {
            stdout: { on: vi.fn() },
            stderr: {
              on: vi.fn((event, cb) => {
                if (isDelete && event === 'data') cb(Buffer.from('rm denied'));
              }),
            },
            on: vi.fn((event, cb) => {
              if (event === 'close') cb(isDelete ? 1 : 0);
            }),
            stdin: { write: vi.fn(), end: vi.fn() },
          } as any;
        });

        const result = await mergeSecrets({
          destinationPath: 'websites/github.com/alice',
          sourcePath: 'totp/github/alice',
          password: 'real-password',
          metadata: {},
          rawBody: '',
          deleteSource: true,
        });

        expect(result.destinationPath).toBe('websites/github.com/alice');
        expect(result.sourcePath).toBe('totp/github/alice');
        expect(result.deletedSource).toBe(false);
        expect(result.deleteError).toContain('rm denied');
      });

      it('rejects empty or identical paths', async () => {
        await expect(
          mergeSecrets({
            destinationPath: '',
            sourcePath: 'totp/github/alice',
            password: 'pwd',
            metadata: {},
            rawBody: '',
            deleteSource: true,
          })
        ).rejects.toThrow('required');

        await expect(
          mergeSecrets({
            destinationPath: 'websites/github.com/alice',
            sourcePath: 'websites/github.com/alice',
            password: 'pwd',
            metadata: {},
            rawBody: '',
            deleteSource: true,
          })
        ).rejects.toThrow('different');
      });
    });

    it('syncSecrets should run sync command', async () => {
      mockSpawnSuccess('');
      await syncSecrets();
      expect(spawn).toHaveBeenCalledWith('gopass', ['sync'], expect.any(Object));
    });

    it('generatePassword should run pwgen command', async () => {
      mockSpawnSuccess('random_generated_pwd');
      const pwd = await generatePassword(['20', '-n']);
      expect(pwd).toBe('random_generated_pwd');
      expect(spawn).toHaveBeenCalledWith('gopass', ['pwgen', '20', '-n'], expect.any(Object));
    });
  });
});
