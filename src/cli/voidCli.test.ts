import { describe, expect, it, vi } from 'vitest';
import { runVoidCli } from './voidCli';

describe('voidCli', () => {
  it('prints the figlet Void banner and command cards on --help', async () => {
    let stdout = '';
    const code = await runVoidCli(['--help'], {
      writeStdout: (t) => (stdout += t),
      color: false,
      ascii: true,
      version: '3.2.0',
    });
    expect(code).toBe(0);
    expect(stdout).toContain('COMMANDS');
    expect(stdout).toContain('EXAMPLES');
    expect(stdout).not.toContain('.::++++::.');
    expect(stdout).toContain('void run');
    expect(stdout).toContain('void mcp');
    expect(stdout).toContain('void status');
    expect(stdout).toContain('docker compose up');
  });

  it('prints version on --version', async () => {
    let stdout = '';
    const code = await runVoidCli(['--version'], {
      writeStdout: (t) => (stdout += t),
      version: '3.2.0',
    });
    expect(code).toBe(0);
    expect(stdout.trim()).toBe('void v3.2.0');
  });

  it('delegates mcp subcommand silently with zero banner', async () => {
    let stdout = '';
    const runVoidMcp = vi.fn().mockResolvedValue(undefined);
    const code = await runVoidCli(['mcp'], {
      writeStdout: (t) => (stdout += t),
      runVoidMcp,
    });
    expect(code).toBe(0);
    expect(runVoidMcp).toHaveBeenCalledTimes(1);
    expect(stdout).toBe('');
  });

  it('prints live bridge and .env.void status on void status', async () => {
    let stdout = '';
    const code = await runVoidCli(['status'], {
      writeStdout: (t) => (stdout += t),
      color: false,
      ascii: true,
      version: '3.2.0',
      cwd: () => '/repo/app',
      fileExists: () => true,
      readFile: () => 'PORT=3000\nSTRIPE_KEY=void://default/api/stripe\n',
      listViaIpc: vi.fn().mockResolvedValue({
        ok: true,
        entries: [{ handle: 'void://default/api/stripe' }],
      }),
    });

    expect(code).toBe(0);
    expect(stdout).toContain('Connected');
    expect(stdout).toContain('1 brokerable secret authorized');
    expect(stdout).toContain('1 void:// pointer | 1 config var');
  });

  it('returns exit 2 for unknown subcommands', async () => {
    let stderr = '';
    const code = await runVoidCli(['bogus'], {
      writeStderr: (t) => (stderr += t),
    });
    expect(code).toBe(2);
    expect(stderr).toContain('unknown command "bogus"');
  });
});
