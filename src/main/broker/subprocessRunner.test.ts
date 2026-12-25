import { describe, expect, it, vi } from 'vitest';
import { EventEmitter } from 'events';
import { PassThrough } from 'stream';
import type { CallerAttribution } from '../gatekeeper/types';
import type { CanonicalBrokerPolicy } from './types';
import {
  BrokerSubprocessAuditEvent,
  createSlidingWindowScrubberStream,
  DANGEROUS_ENV_VARS,
  executeBrokeredSubprocess,
  isDangerousEnvVarName,
} from './subprocessRunner';

const CALLER: CallerAttribution = {
  pid: 4242,
  uid: 1000,
  processName: 'node',
  executablePath: '/usr/bin/node',
  verified: true,
  transport: 'unix-socket',
};

function makePolicy(overrides: Partial<CanonicalBrokerPolicy> = {}): CanonicalBrokerPolicy {
  return {
    brokerable: true,
    allow_raw_read: false,
    allowed_hosts: ['api.openai.com'],
    inject_mode: 'env',
    require_touch: false,
    max_lease_seconds: 300,
    ...overrides,
  };
}

function createFakeChild(
  behavior: (child: EventEmitter & { stdout: PassThrough; stderr: PassThrough; kill: ReturnType<typeof vi.fn> }) => void
) {
  const child = new EventEmitter() as EventEmitter & {
    stdout: PassThrough;
    stderr: PassThrough;
    kill: ReturnType<typeof vi.fn>;
  };
  child.stdout = new PassThrough();
  child.stderr = new PassThrough();
  child.kill = vi.fn(() => true);
  setImmediate(() => behavior(child));
  return child as unknown as ReturnType<typeof import('child_process').spawn>;
}

describe('subprocessRunner', () => {
  it('blocks every dangerous environment variable including Windows case variants', async () => {
    const auditEvents: BrokerSubprocessAuditEvent[] = [];
    for (const envVar of DANGEROUS_ENV_VARS) {
      expect(isDangerousEnvVarName(envVar)).toBe(true);
      expect(isDangerousEnvVarName(envVar.toLowerCase())).toBe(true);
    }

    const mixedCaseCases = ['LD_PRELOAD', 'ld_preload', 'ComSpec', 'PathExt', 'Path', 'node_options'];
    for (const envVar of mixedCaseCases) {
      const res = await executeBrokeredSubprocess(
        {
          secrets: { [envVar]: 'void://work/api-key' },
          command: process.execPath,
          args: ['-e', 'process.exit(0)'],
        },
        CALLER,
        {
          getPolicy: async () => makePolicy(),
          resolveSecret: async () => 'super-secret-value',
          requestConsent: async () => ({ approved: true, touchVerified: false, decision: 'approved' }),
          recordAudit: (e) => {
            auditEvents.push(e);
          },
        }
      );

      expect(res.ok).toBe(false);
      expect(res.error).toContain('forbidden');
    }

    expect(auditEvents).toHaveLength(mixedCaseCases.length);
    expect(auditEvents.every((e) => e.eventType === 'policy_deny' && e.decision === 'denied')).toBe(true);
  });

  it('rejects invalid commands, invalid env names, non-void handles, and non-env policies', async () => {
    const emptyCmd = await executeBrokeredSubprocess(
      { secrets: {}, command: '   ' },
      CALLER,
      { getPolicy: async () => makePolicy(), resolveSecret: async () => 'x' }
    );
    expect(emptyCmd.ok).toBe(false);

    const badEnv = await executeBrokeredSubprocess(
      { secrets: { '1BAD-NAME': 'void://work/key' }, command: process.execPath },
      CALLER,
      { getPolicy: async () => makePolicy(), resolveSecret: async () => 'x' }
    );
    expect(badEnv.ok).toBe(false);
    expect(badEnv.error).toContain('Invalid environment variable name');

    const badHandle = await executeBrokeredSubprocess(
      { secrets: { API_KEY: 'https://example.com/secret' }, command: process.execPath },
      CALLER,
      { getPolicy: async () => makePolicy(), resolveSecret: async () => 'x' }
    );
    expect(badHandle.ok).toBe(false);
    expect(badHandle.error).toContain('Invalid opaque secret handle');

    const notBrokerable = await executeBrokeredSubprocess(
      { secrets: { API_KEY: 'void://work/key' }, command: process.execPath },
      CALLER,
      {
        getPolicy: async () => makePolicy({ brokerable: false }),
        resolveSecret: async () => 'x',
      }
    );
    expect(notBrokerable.ok).toBe(false);
    expect(notBrokerable.error).toContain('not marked brokerable');

    const wrongMode = await executeBrokeredSubprocess(
      { secrets: { API_KEY: 'void://work/key' }, command: process.execPath },
      CALLER,
      {
        getPolicy: async () => makePolicy({ inject_mode: 'http_header' }),
        resolveSecret: async () => 'x',
      }
    );
    expect(wrongMode.ok).toBe(false);
    expect(wrongMode.error).toContain('does not allow env injection');
  });

  it('requires Gatekeeper consent when no valid lease exists and fails closed on denial or missing touch', async () => {
    const auditEvents: BrokerSubprocessAuditEvent[] = [];
    const denied = await executeBrokeredSubprocess(
      {
        secrets: { API_KEY: 'void://work/key' },
        command: process.execPath,
        args: ['-e', 'console.log("should not run")'],
      },
      CALLER,
      {
        getPolicy: async () => makePolicy(),
        hasValidLease: async () => ({ valid: false, touchVerified: false }),
        requestConsent: async () => ({ approved: false, touchVerified: false, decision: 'denied' }),
        resolveSecret: async () => {
          throw new Error('must not decrypt when denied');
        },
        recordAudit: (e) => {
          auditEvents.push(e);
        },
      }
    );
    expect(denied.ok).toBe(false);
    expect(auditEvents[0]).toMatchObject({ eventType: 'policy_deny', decision: 'denied' });

    const missingTouch = await executeBrokeredSubprocess(
      {
        secrets: { API_KEY: 'void://work/key' },
        command: process.execPath,
        args: ['-e', 'console.log("should not run")'],
      },
      CALLER,
      {
        getPolicy: async () => makePolicy({ require_touch: true }),
        requestConsent: async () => ({ approved: true, touchVerified: false, decision: 'approved' }),
        resolveSecret: async () => {
          throw new Error('must not decrypt without touch');
        },
      }
    );
    expect(missingTouch.ok).toBe(false);
    expect(missingTouch.error).toContain('touch verification required');
  });

  it('injects secrets strictly into isolated child env without mutating process.env and scrubs real stdout/stderr', async () => {
    const secretVal = 'sk-void-test+secret/98765=xyz';
    const envName = 'VOID_TEST_INJECTED_KEY_99';
    delete process.env[envName];

    const auditEvents: BrokerSubprocessAuditEvent[] = [];
    const res = await executeBrokeredSubprocess(
      {
        secrets: { [envName]: 'void://work/openai' },
        command: process.execPath,
        args: [
          '-e',
          `
            const val = process.env['${envName}'];
            process.stdout.write('raw=' + val + ' url=' + encodeURIComponent(val) + '\\n');
            process.stderr.write('b64=' + Buffer.from(val).toString('base64') + ' b64url=' + Buffer.from(val).toString('base64url') + '\\n');
          `,
        ],
      },
      CALLER,
      {
        getPolicy: async () => makePolicy(),
        hasValidLease: async () => ({ valid: true, touchVerified: true, leaseId: 'lease-1' }),
        resolveSecret: async () => secretVal,
        recordAudit: (e) => {
          auditEvents.push(e);
        },
      }
    );

    expect(process.env[envName]).toBeUndefined();
    expect(res.ok).toBe(true);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe('raw=[REDACTED] url=[REDACTED]\n');
    expect(res.stderr).toBe('b64=[REDACTED] b64url=[REDACTED]\n');
    expect(res.scrubbedCount).toBe(4);
    expect(res.stdout).not.toContain(secretVal);
    expect(res.stderr).not.toContain(Buffer.from(secretVal).toString('base64'));
    expect(auditEvents).toHaveLength(1);
    expect(auditEvents[0]).toMatchObject({
      eventType: 'broker_request',
      decision: 'approved',
      touchVerified: true,
      targetHandle: 'void://work/openai',
    });
    expect(JSON.stringify(auditEvents[0])).not.toContain(secretVal);
  });

  it('scrubs raw, encodeURIComponent, base64, and base64url variants split across tiny 2-5 byte chunks', async () => {
    const secret = 'sk-chunk+boundary/secret=42';
    const variants = [
      secret,
      encodeURIComponent(secret),
      Buffer.from(secret).toString('base64'),
      Buffer.from(secret).toString('base64url'),
    ];
    const combined = `before|${variants.join('|mid|')}|after`;

    // Direct scrubber test with 2-byte chunks
    const scrubber = createSlidingWindowScrubberStream([secret]);
    let out = '';
    let replacements = 0;
    for (let i = 0; i < combined.length; i += 2) {
      const r = scrubber.push(combined.slice(i, i + 2));
      out += r.text;
      replacements += r.replacements;
    }
    const flushed = scrubber.flush();
    out += flushed.text;
    replacements += flushed.replacements;

    expect(out).toBe('before|[REDACTED]|mid|[REDACTED]|mid|[REDACTED]|mid|[REDACTED]|after');
    expect(replacements).toBe(4);

    // End-to-end subprocessRunner test streaming 3-byte chunks on stdout & stderr
    const res = await executeBrokeredSubprocess(
      {
        secrets: { TOKEN: 'void://work/token' },
        command: 'fake-cmd',
      },
      CALLER,
      {
        getPolicy: async () => makePolicy(),
        requestConsent: async () => ({ approved: true, touchVerified: false, decision: 'approved_once' }),
        resolveSecret: async () => secret,
        spawnImpl: () =>
          createFakeChild((child) => {
            const payload = `hdr:${secret}:b64:${Buffer.from(secret).toString('base64')}:end`;
            for (let i = 0; i < payload.length; i += 3) {
              child.stdout.write(payload.slice(i, i + 3));
              child.stderr.write(payload.slice(i, i + 3));
            }
            child.stdout.end();
            child.stderr.end();
            child.emit('close', 0, null);
          }),
      }
    );

    expect(res.ok).toBe(true);
    expect(res.stdout).toBe('hdr:[REDACTED]:b64:[REDACTED]:end');
    expect(res.stderr).toBe('hdr:[REDACTED]:b64:[REDACTED]:end');
    expect(res.scrubbedCount).toBe(4);
  });

  it('uses injected createScrubberStream when provided and caps buffered output cleanly', async () => {
    const createScrubberStream = vi.fn(() => ({
      push: (chunk: string) => ({ text: chunk.replace(/SECRET/g, '[CUSTOM]'), replacements: chunk.includes('SECRET') ? 1 : 0 }),
      flush: () => ({ text: '', replacements: 0 }),
    }));

    const res = await executeBrokeredSubprocess(
      {
        secrets: { API_KEY: 'void://work/custom' },
        command: 'fake-cmd',
      },
      CALLER,
      {
        getPolicy: async () => makePolicy(),
        hasValidLease: async () => ({ valid: true, touchVerified: false }),
        resolveSecret: async () => 'SECRET',
        createScrubberStream,
        maxOutputBytes: 32,
        spawnImpl: () =>
          createFakeChild((child) => {
            child.stdout.write('SECRET-' + 'a'.repeat(100));
            child.stdout.end();
            child.stderr.end();
            child.emit('close', 0, null);
          }),
      }
    );

    expect(createScrubberStream).toHaveBeenCalledTimes(2);
    expect(res.ok).toBe(true);
    expect(res.stdout).toContain('[CUSTOM]-');
    expect(res.stdout).toContain('[output truncated]');
    expect(res.scrubbedCount).toBe(1);
  });

  it('enforces subprocess timeout and returns ok: false with timeout error', async () => {
    const res = await executeBrokeredSubprocess(
      {
        secrets: {},
        command: process.execPath,
        args: ['-e', 'setTimeout(() => {}, 10000)'],
        timeoutMs: 120,
      },
      CALLER,
      {
        getPolicy: async () => makePolicy(),
        resolveSecret: async () => 'unused',
      }
    );

    expect(res.ok).toBe(false);
    expect(res.error).toContain('timed out');
  });

  it('passes safe non-secret static env vars while blocking dangerous keys', async () => {
    const okRes = await executeBrokeredSubprocess(
      {
        secrets: {},
        env: { PORT: '3000', APP_MODE: 'dev' },
        command: process.execPath,
        args: ['-e', 'console.log(process.env.PORT + ":" + process.env.APP_MODE)'],
      },
      CALLER,
      {
        getPolicy: async () => makePolicy(),
        resolveSecret: async () => 'unused',
      }
    );

    expect(okRes.ok).toBe(true);
    expect(okRes.stdout.trim()).toBe('3000:dev');

    const badRes = await executeBrokeredSubprocess(
      {
        secrets: {},
        env: { LD_PRELOAD: '/tmp/evil.so' },
        command: process.execPath,
        args: ['-e', 'console.log("nope")'],
      },
      CALLER,
      {
        getPolicy: async () => makePolicy(),
        resolveSecret: async () => 'unused',
      }
    );

    expect(badRes.ok).toBe(false);
    expect(badRes.error).toMatch(/unsafe environment variable/i);
  });
});
