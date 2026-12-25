import { describe, expect, it, vi } from 'vitest';
import { parseEnvVoidContent, parseVoidRunArgs, runVoidRun } from './voidRun';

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

  it('parses .env.void files into void:// secrets and non-secret config vars while skipping unsafe keys', () => {
    const parsed = parseEnvVoidContent([
      '# comment',
      'PORT=3000',
      'export NODE_ENV="production"',
      'STRIPE_KEY=void://default/api/stripe',
      "DATABASE_URL='void://default/db/main'",
      'LD_PRELOAD=/tmp/evil.so',
      'BAD LINE WITHOUT EQUALS',
    ].join('\n'));

    expect(parsed.secrets).toEqual({
      STRIPE_KEY: 'void://default/api/stripe',
      DATABASE_URL: 'void://default/db/main',
    });
    expect(parsed.plainEnv).toEqual({
      PORT: '3000',
      NODE_ENV: 'production',
    });
    expect(parsed.skipped).toContain('LD_PRELOAD');
  });

  it('auto-loads .env.void, prints Void banner to stderr only, and keeps stdout pure', async () => {
    let stdout = '';
    let stderr = '';
    const execViaIpc = vi.fn().mockResolvedValue({
      ok: true,
      exitCode: 0,
      stdout: '{"status":"ok"}\n',
      stderr: '',
      scrubbedCount: 1,
    });

    const code = await runVoidRun(['--', 'docker', 'compose', 'up'], {
      cwd: () => '/repo/app',
      fileExists: (p) => p.endsWith('.env.void'),
      readFile: () => 'PORT=3000\nSTRIPE_KEY=void://default/api/stripe\n',
      execViaIpc,
      isStderrTty: true,
      color: false,
      writeStdout: (t) => (stdout += t),
      writeStderr: (t) => (stderr += t),
    });

    expect(code).toBe(0);
    expect(execViaIpc).toHaveBeenCalledWith(
      {
        secrets: { STRIPE_KEY: 'void://default/api/stripe' },
        env: { PORT: '3000' },
        command: 'docker',
        args: ['compose', 'up'],
      },
      expect.any(Object)
    );
    expect(stdout).toBe('{"status":"ok"}\n');
    expect(stderr).toContain('◉ VOID');
    expect(stderr).toContain('1 secret in RAM');
    expect(stderr).toContain('docker compose up');
    expect(stderr).toContain('1 secret leak scrubbed');
  });
});
