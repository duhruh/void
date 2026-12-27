import { describe, expect, it, vi } from 'vitest';
import { resolveCallerAttribution, sanitizeCommandLine } from './peerInfo';

describe('peerInfo', () => {
  it('sanitizes control chars, truncates long lines, and redacts inline secret flags', () => {
    expect(sanitizeCommandLine('git\0commit\n-S\t--token=supersecret --password "my pass"')).toBe(
      'git commit -S --token=[REDACTED] --password [REDACTED]'
    );
    const long = `cmd ${'x'.repeat(600)}`;
    const sanitized = sanitizeCommandLine(long)!;
    expect(sanitized.length).toBeLessThanOrEqual(513);
    expect(sanitized.endsWith('…')).toBe(true);
    expect(sanitizeCommandLine('   \r\n  ')).toBeUndefined();
  });

  it('resolves Linux caller metadata and parent chain from injected procFs', async () => {
    const files: Record<string, string> = {
      '/proc/200/comm': 'gpg-agent\n',
      '/proc/200/cmdline': '/usr/bin/gpg-agent\0--daemon\0--token=abc\0',
      '/proc/200/status': 'Name:\tgpg-agent\nPPid:\t100\n',
      '/proc/100/comm': 'git\n',
      '/proc/100/status': 'Name:\tgit\nPPid:\t1\n',
      '/proc/1/comm': 'systemd\n',
      '/proc/1/status': 'Name:\tsystemd\nPPid:\t0\n',
    };
    const links: Record<string, string> = {
      '/proc/200/exe': '/usr/bin/gpg-agent',
      '/proc/100/exe': '/usr/bin/git',
      '/proc/1/exe': '/usr/lib/systemd/systemd',
    };

    const result = await resolveCallerAttribution(
      { pid: 200, uid: 1000, gid: 1000, verified: true, transport: 'unix-socket' },
      {
        platform: 'linux',
        procFs: {
          readlinkSync: (p) => {
            if (!(p in links)) throw new Error('ENOENT');
            return links[p];
          },
          readFileSync: (p) => {
            if (!(p in files)) throw new Error('ENOENT');
            return files[p];
          },
        },
      }
    );

    expect(result).toEqual({
      pid: 200,
      uid: 1000,
      gid: 1000,
      verified: true,
      transport: 'unix-socket',
      executablePath: '/usr/bin/gpg-agent',
      processName: 'gpg-agent',
      commandLine: '/usr/bin/gpg-agent --daemon --token=[REDACTED]',
      parentChain: [
        { pid: 100, processName: 'git', executablePath: '/usr/bin/git' },
        { pid: 1, processName: 'systemd', executablePath: '/usr/lib/systemd/systemd' },
      ],
    });
  });

  it('resolves macOS caller metadata via ps without shell interpolation', async () => {
    const execCommand = vi.fn(async (_file: string, args: string[]) => {
      if (args.includes('321')) {
        return { stdout: '111 /opt/homebrew/bin/gpg-agent /opt/homebrew/bin/gpg-agent --daemon\n', stderr: '' };
      }
      if (args.includes('111')) {
        return { stdout: '1 /usr/bin/git /usr/bin/git commit -S\n', stderr: '' };
      }
      return { stdout: '', stderr: '' };
    });

    const result = await resolveCallerAttribution(
      { pid: 321, uid: 501, verified: true, transport: 'unix-socket' },
      { platform: 'darwin', execCommand, maxParentDepth: 2 }
    );

    expect(execCommand).toHaveBeenCalledWith('ps', ['-p', '321', '-o', 'ppid=,comm=,args=']);
    expect(result.executablePath).toBe('/opt/homebrew/bin/gpg-agent');
    expect(result.processName).toBe('gpg-agent');
    expect(result.parentChain).toEqual([
      { pid: 111, processName: 'git', executablePath: '/usr/bin/git' },
    ]);
  });

  it('resolves Windows caller metadata via PowerShell CIM query and guards against invalid PIDs', async () => {
    const execCommand = vi.fn(async (_file: string, args: string[]) => {
      const cmd = args[args.length - 1];
      if (cmd.includes('ProcessId=456')) {
        return {
          stdout: JSON.stringify({
            ProcessId: 456,
            ParentProcessId: 123,
            Name: 'gpg-agent.exe',
            ExecutablePath: 'C:\\Program Files\\GnuPG\\bin\\gpg-agent.exe',
            CommandLine: '"C:\\Program Files\\GnuPG\\bin\\gpg-agent.exe" --daemon',
          }),
          stderr: '',
        };
      }
      if (cmd.includes('ProcessId=123')) {
        return {
          stdout: JSON.stringify({
            ProcessId: 123,
            ParentProcessId: 0,
            Name: 'git.exe',
            ExecutablePath: 'C:\\Program Files\\Git\\cmd\\git.exe',
          }),
          stderr: '',
        };
      }
      return { stdout: '', stderr: '' };
    });

    const result = await resolveCallerAttribution(
      { pid: 456, sid: 'S-1-5-21-100', verified: true, transport: 'named-pipe' },
      { platform: 'win32', execCommand }
    );

    expect(result.sid).toBe('S-1-5-21-100');
    expect(result.executablePath).toBe('C:\\Program Files\\GnuPG\\bin\\gpg-agent.exe');
    expect(result.processName).toBe('gpg-agent.exe');
    expect(result.parentChain).toEqual([
      { pid: 123, processName: 'git.exe', executablePath: 'C:\\Program Files\\Git\\cmd\\git.exe' },
    ]);

    // Invalid PIDs must never invoke execCommand
    execCommand.mockClear();
    const bad = await resolveCallerAttribution(
      { pid: -1, verified: false, transport: 'named-pipe' },
      { platform: 'win32', execCommand }
    );
    expect(execCommand).not.toHaveBeenCalled();
    expect(bad.executablePath).toBeUndefined();
  });

  it('batches Windows self and parent chain resolution into a single PowerShell call', async () => {
    const execCommand = vi.fn(async () => ({
      stdout: JSON.stringify({
        chain: [
          {
            ProcessId: 900,
            ParentProcessId: 500,
            Name: 'pinentry-void.exe',
            ExecutablePath: 'C:\\Void\\pinentry-void.exe',
            CommandLine: '"C:\\Void\\pinentry-void.exe" --token=secret',
          },
          {
            ProcessId: 500,
            ParentProcessId: 200,
            Name: 'gpg-agent.exe',
            ExecutablePath: 'C:\\Program Files\\GnuPG\\bin\\gpg-agent.exe',
          },
          {
            ProcessId: 200,
            ParentProcessId: 500, // cycle must be stopped safely
            Name: 'gopass.exe',
            ExecutablePath: 'C:\\Tools\\gopass.exe',
          },
          {
            ProcessId: 500,
            ParentProcessId: 100,
            Name: 'gpg-agent.exe',
            ExecutablePath: 'C:\\Program Files\\GnuPG\\bin\\gpg-agent.exe',
          },
        ],
      }),
      stderr: '',
    }));

    const result = await resolveCallerAttribution(
      { pid: 900, sid: 'S-1-5-21-100', verified: true, transport: 'named-pipe' },
      { platform: 'win32', execCommand, maxParentDepth: 4 }
    );

    expect(execCommand).toHaveBeenCalledTimes(1);
    expect(result.executablePath).toBe('C:\\Void\\pinentry-void.exe');
    expect(result.processName).toBe('pinentry-void.exe');
    expect(result.commandLine).toBe('"C:\\Void\\pinentry-void.exe" --token=[REDACTED]');
    expect(result.parentChain).toEqual([
      { pid: 500, processName: 'gpg-agent.exe', executablePath: 'C:\\Program Files\\GnuPG\\bin\\gpg-agent.exe' },
      { pid: 200, processName: 'gopass.exe', executablePath: 'C:\\Tools\\gopass.exe' },
    ]);

    // Single-element chain (non-array object normalized by PowerShell 5.1)
    execCommand.mockResolvedValueOnce({
      stdout: JSON.stringify({
        chain: {
          ProcessId: 901,
          ParentProcessId: 0,
          Name: 'pinentry-void.exe',
          ExecutablePath: 'C:\\Void\\pinentry-void.exe',
        },
      }),
      stderr: '',
    });
    const single = await resolveCallerAttribution(
      { pid: 901, verified: true, transport: 'named-pipe' },
      { platform: 'win32', execCommand }
    );
    expect(execCommand).toHaveBeenCalledTimes(2);
    expect(single.processName).toBe('pinentry-void.exe');
    expect(single.parentChain).toBeUndefined();
  });
});
