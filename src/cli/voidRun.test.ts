import { describe, expect, it, vi } from 'vitest';
import { parseVoidRunArgs, runVoidRun } from './voidRun';

describe('voidRun CLI', () => {
  it('parses repeated --secret flags, optional --timeout/--cwd, and trailing command after --', () => {
    const parsed = parseVoidRunArgs([
      'run',
      '--secret',
      'OPENAI_API_KEY=void://work/openai',
      '--secret=GH_TOKEN=void://work/github',
      '--timeout',
      '15000',
      '--cwd=/tmp/repo',
      '--',
      'node',
      '-e',
      'console.log("ok")',
    ]);

    expect(parsed).toEqual({
      secrets: {
        OPENAI_API_KEY: 'void://work/openai',
        GH_TOKEN: 'void://work/github',
      },
      timeoutMs: 15000,
      cwd: '/tmp/repo',
      command: 'node',
      args: ['-e', 'console.log("ok")'],
    });
  });

  it('rejects invalid flags, missing --, and malformed --secret mappings', () => {
    expect(() => parseVoidRunArgs(['--secret', 'NO_EQUALS', '--', 'node'])).toThrow(/Invalid --secret/);
    expect(() => parseVoidRunArgs(['--secret', 'BAD=https://example.com', '--', 'node'])).toThrow(/Invalid opaque handle/);
    expect(() => parseVoidRunArgs(['--bogus', '--', 'node'])).toThrow(/Unknown option: --bogus/);
    expect(() => parseVoidRunArgs(['--secret', 'A=void://v/e', 'node'])).toThrow(/Missing "--"/);
    expect(() => parseVoidRunArgs(['--secret', 'A=void://v/e'])).toThrow(/Missing "--"/);
    expect(() => parseVoidRunArgs(['--timeout', '0', '--', 'node'])).toThrow(/Invalid --timeout/);
    expect(() => parseVoidRunArgs(['--'])).toThrow(/Missing command/);
  });

  it('sends broker_exec over IPC, writes scrubbed output, and propagates child exit code', async () => {
    let out = '';
    let err = '';
    const execViaIpc = vi.fn(async () => ({
      ok: true,
      exitCode: 42,
      stdout: 'scrubbed:[REDACTED]\n',
      stderr: 'warn:[REDACTED]\n',
      scrubbedCount: 2,
    }));

    const code = await runVoidRun(
      ['--secret', 'API_KEY=void://work/api', '--', 'my-tool', '--flag'],
      {
        execViaIpc,
        writeStdout: (t) => {
          out += t;
        },
        writeStderr: (t) => {
          err += t;
        },
      }
    );

    expect(execViaIpc).toHaveBeenCalledWith(
      {
        secrets: { API_KEY: 'void://work/api' },
        command: 'my-tool',
        args: ['--flag'],
      },
      expect.any(Object)
    );
    expect(out).toBe('scrubbed:[REDACTED]\n');
    expect(err).toBe('warn:[REDACTED]\n');
    expect(code).toBe(42);
  });

  it('returns 1 cleanly when Gatekeeper denies execution or IPC fails', async () => {
    let err = '';
    const deniedCode = await runVoidRun(['--secret', 'API_KEY=void://work/api', '--', 'node'], {
      execViaIpc: async () => ({
        ok: false,
        exitCode: null,
        stdout: '',
        stderr: '',
        scrubbedCount: 0,
        error: 'Gatekeeper denied env injection',
      }),
      writeStdout: () => {},
      writeStderr: (t) => {
        err += t;
      },
    });
    expect(deniedCode).toBe(1);
    expect(err).toContain('Gatekeeper denied env injection');
  });
});
