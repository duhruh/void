import { describe, it, expect } from 'vitest';
import {
  boostPathsByLocalContext,
  parseDurationSeconds,
  parseIntentCommand,
  toDashboardAction,
} from './intentCommandParser';
import type { LocalContextSnapshot } from '../../firewall/contextAwareness';

describe('parseDurationSeconds', () => {
  it('parses common compact and long duration units', () => {
    expect(parseDurationSeconds('30s')).toBe(30);
    expect(parseDurationSeconds('15m')).toBe(900);
    expect(parseDurationSeconds('1h')).toBe(3600);
    expect(parseDurationSeconds('2d')).toBe(172800);
    expect(parseDurationSeconds('1w')).toBe(604800);
    expect(parseDurationSeconds('45mins')).toBe(2700);
    expect(parseDurationSeconds('invalid')).toBeUndefined();
    expect(parseDurationSeconds('0h')).toBeUndefined();
    expect(parseDurationSeconds(undefined)).toBeUndefined();
  });
});

describe('parseIntentCommand', () => {
  it('parses explicit /share commands with duration and signed flag', () => {
    const cmd = parseIntentCommand('/share work/aws/prod for 1h signed');
    expect(cmd).toMatchObject({
      kind: 'share',
      mode: 'command',
      entry: 'work/aws/prod',
      duration: '1h',
      durationSeconds: 3600,
      signed: true,
      confirmationTarget: 'drop',
    });

    const quoted = parseIntentCommand('/share "personal/passport renewal" 2d');
    expect(quoted).toMatchObject({
      kind: 'share',
      mode: 'command',
      entry: 'personal/passport renewal',
      duration: '2d',
      durationSeconds: 172800,
      signed: false,
    });
  });

  it('parses explicit /lease commands with handle, agent, and duration', () => {
    const cmd = parseIntentCommand('/lease void://infra/postgres to claude 30m');
    expect(cmd).toMatchObject({
      kind: 'lease',
      mode: 'command',
      handle: 'void://infra/postgres',
      agent: 'claude',
      duration: '30m',
      durationSeconds: 1800,
      confirmationTarget: 'broker-lease',
    });

    const withFor = parseIntentCommand('/lease db-prod to codex for 1h');
    expect(withFor).toMatchObject({
      kind: 'lease',
      mode: 'command',
      handle: 'db-prod',
      agent: 'codex',
      duration: '1h',
      durationSeconds: 3600,
    });
  });

  it('parses explicit /audit, /redact and drop, /redact, and /ask commands', () => {
    expect(parseIntentCommand('/audit today')).toMatchObject({
      kind: 'audit',
      mode: 'command',
      filter: 'today',
      today: true,
      confirmationTarget: 'audit',
    });

    expect(parseIntentCommand('/audit broker_lease')).toMatchObject({
      kind: 'audit',
      mode: 'command',
      filter: 'broker_lease',
      today: false,
    });

    expect(parseIntentCommand('/audit')).toMatchObject({
      kind: 'audit',
      mode: 'command',
      filter: undefined,
      today: false,
    });

    expect(parseIntentCommand('/redact and drop')).toMatchObject({
      kind: 'redact-drop',
      mode: 'command',
      confirmationTarget: 'drop-preflight',
    });

    expect(parseIntentCommand('/redact')).toMatchObject({
      kind: 'redact-drop',
      mode: 'command',
      confirmationTarget: 'drop-preflight',
    });

    expect(parseIntentCommand('/ask how do I rotate staging keys')).toMatchObject({
      kind: 'ask',
      mode: 'command',
      query: 'how do I rotate staging keys',
      confirmationTarget: 'doc-qa',
    });
  });

  it('returns mode: suggestion for bare natural-language verb phrases', () => {
    expect(parseIntentCommand('share aws/prod for 1h signed')).toMatchObject({
      kind: 'share',
      mode: 'suggestion',
      entry: 'aws/prod',
      duration: '1h',
      signed: true,
    });

    expect(parseIntentCommand('lease api/stripe to cursor 15m')).toMatchObject({
      kind: 'lease',
      mode: 'suggestion',
      handle: 'api/stripe',
      agent: 'cursor',
      duration: '15m',
    });

    expect(parseIntentCommand('audit today')).toMatchObject({
      kind: 'audit',
      mode: 'suggestion',
      today: true,
    });

    expect(parseIntentCommand('redact and drop')).toMatchObject({
      kind: 'redact-drop',
      mode: 'suggestion',
    });

    expect(parseIntentCommand('redact')).toMatchObject({
      kind: 'redact-drop',
      mode: 'suggestion',
    });
  });

  it('ignores existing /new and /totp commands and unrelated searches', () => {
    expect(parseIntentCommand('/new github.com alice')).toBeNull();
    expect(parseIntentCommand('/totp github')).toBeNull();
    expect(parseIntentCommand('/otp aws')).toBeNull();
    expect(parseIntentCommand('/unknown test')).toBeNull();
    expect(parseIntentCommand('sharepoint')).toBeNull();
    expect(parseIntentCommand('audit')).toBeNull();
    expect(parseIntentCommand('personal/banking/chase')).toBeNull();
    expect(parseIntentCommand('austin staging postgres')).toBeNull();
  });

  it('maps parsed intent commands to confirmation DashboardActions without mutations', () => {
    expect(toDashboardAction(parseIntentCommand('/share work/aws for 1h signed')!)).toEqual({
      action: 'intent',
      intent: 'share',
      entry: 'work/aws',
      duration: '1h',
      durationSeconds: 3600,
      signed: true,
    });

    expect(toDashboardAction(parseIntentCommand('/lease db to claude 30m')!)).toEqual({
      action: 'intent',
      intent: 'lease',
      handle: 'db',
      agent: 'claude',
      duration: '30m',
      durationSeconds: 1800,
    });

    expect(toDashboardAction(parseIntentCommand('/audit today')!)).toEqual({
      action: 'intent',
      intent: 'audit',
      filter: 'today',
      today: true,
    });

    expect(toDashboardAction(parseIntentCommand('/redact and drop')!)).toEqual({
      action: 'intent',
      intent: 'redact-drop',
      preflightScan: true,
    });

    expect(toDashboardAction(parseIntentCommand('/ask passport expiry')!)).toEqual({
      action: 'intent',
      intent: 'ask',
      query: 'passport expiry',
    });

    expect(toDashboardAction(parseIntentCommand('/scan "C:\\code\\acme"')!)).toEqual({
      action: 'intent',
      intent: 'scan',
      dirPath: 'C:\\code\\acme',
    });

    expect(toDashboardAction(parseIntentCommand('/cleanup')!)).toEqual({
      action: 'intent',
      intent: 'cleanup',
    });

    expect(toDashboardAction(parseIntentCommand('/panic')!)).toEqual({
      action: 'intent',
      intent: 'workflows',
      workflowHint: 'panic',
    });
  });

  it('parses /drop, /scan, /onboard, /cleanup, /refactor, and workflow commands', () => {
    expect(parseIntentCommand('/drop staging/api for 1h signed')).toMatchObject({
      kind: 'share',
      mode: 'command',
      entry: 'staging/api',
      duration: '1h',
      durationSeconds: 3600,
      signed: true,
      confirmationTarget: 'drop',
    });

    expect(parseIntentCommand('/scan "C:\\code\\my-app"')).toMatchObject({
      kind: 'scan',
      mode: 'command',
      dirPath: 'C:\\code\\my-app',
      confirmationTarget: 'repo-onboarding',
    });

    expect(parseIntentCommand('/onboard /Users/dev/app')).toMatchObject({
      kind: 'scan',
      mode: 'command',
      dirPath: '/Users/dev/app',
      confirmationTarget: 'repo-onboarding',
    });

    expect(parseIntentCommand('/scan')).toMatchObject({
      kind: 'scan',
      mode: 'command',
      dirPath: undefined,
      confirmationTarget: 'repo-onboarding',
    });

    expect(parseIntentCommand('/cleanup')).toMatchObject({
      kind: 'cleanup',
      mode: 'command',
      confirmationTarget: 'vault-cleanup',
    });

    expect(parseIntentCommand('/refactor')).toMatchObject({
      kind: 'cleanup',
      mode: 'command',
      confirmationTarget: 'vault-cleanup',
    });

    expect(parseIntentCommand('/workflows')).toMatchObject({
      kind: 'workflows',
      mode: 'command',
      workflowHint: undefined,
      confirmationTarget: 'security-workflows',
    });

    expect(parseIntentCommand('/rotate')).toMatchObject({
      kind: 'workflows',
      mode: 'command',
      workflowHint: 'rotate',
    });

    expect(parseIntentCommand('/pwgen')).toMatchObject({
      kind: 'workflows',
      mode: 'command',
      workflowHint: 'pwgen',
    });

    expect(parseIntentCommand('/pq')).toMatchObject({
      kind: 'workflows',
      mode: 'command',
      workflowHint: 'pq',
    });

    expect(parseIntentCommand('/panic')).toMatchObject({
      kind: 'workflows',
      mode: 'command',
      workflowHint: 'panic',
    });

    expect(parseIntentCommand('drop staging/key for 10m')).toMatchObject({
      kind: 'share',
      mode: 'suggestion',
      entry: 'staging/key',
      duration: '10m',
    });

    expect(parseIntentCommand('scan repo C:\\code\\demo')).toMatchObject({
      kind: 'scan',
      mode: 'suggestion',
      dirPath: 'C:\\code\\demo',
    });

    expect(parseIntentCommand('onboard repo')).toMatchObject({
      kind: 'scan',
      mode: 'suggestion',
      dirPath: undefined,
    });

    expect(parseIntentCommand('cleanup vault')).toMatchObject({
      kind: 'cleanup',
      mode: 'suggestion',
    });

    expect(parseIntentCommand('refactor vault')).toMatchObject({
      kind: 'cleanup',
      mode: 'suggestion',
    });
  });
});

describe('boostPathsByLocalContext', () => {
  it('returns paths unchanged when context snapshot is absent', () => {
    const paths = ['personal/chase', 'work/github'];
    const result = boostPathsByLocalContext(paths, null);
    expect(result.boostedPaths).toEqual([]);
    expect(result.orderedPaths).toEqual(paths);
    expect(result.reasonsByPath).toEqual({});
  });

  it('boosts entries matching browser origin hostname, repo name/segments, and active app name', () => {
    const snapshot: LocalContextSnapshot = {
      app: {
        appName: 'Postman',
        bundleId: 'com.postmanlabs.mac',
        windowTitle: 'Postman - Billing API',
        source: 'macos',
      },
      origin: {
        origin: 'https://staging.acme.io',
        hostname: 'staging.acme.io',
        reportedAt: Date.now(),
        source: 'extension',
      },
      repo: {
        name: 'billing-api',
        rootPath: '/Users/alice/projects/client-widgets/billing-api',
        vcs: 'jj',
        source: 'window-title',
      },
      capturedAt: Date.now(),
    };

    const paths = [
      'personal/entertainment/netflix',
      'work/tools/postman-token',
      'work/client-widgets/shared-key',
      'work/repos/billing-api/db',
      'websites/staging.acme.io/admin',
      'personal/banking/chase',
    ];

    const result = boostPathsByLocalContext(paths, snapshot);

    expect(result.orderedPaths.slice(0, 4)).toEqual([
      'websites/staging.acme.io/admin',
      'work/repos/billing-api/db',
      'work/tools/postman-token',
      'work/client-widgets/shared-key',
    ]);
    expect(result.boostedPaths).toHaveLength(4);
    expect(result.reasonsByPath['websites/staging.acme.io/admin']).toContain('origin:staging.acme.io');
    expect(result.reasonsByPath['work/repos/billing-api/db']).toContain('repo:billing-api');
    expect(result.reasonsByPath['work/tools/postman-token']).toContain('app:postman');
    expect(result.reasonsByPath['work/client-widgets/shared-key']).toContain('repo-path:client-widgets');
    expect(result.reasonsByPath['personal/entertainment/netflix']).toBeUndefined();
  });

  it('ignores generic app names and generic repo parent directories', () => {
    const snapshot: LocalContextSnapshot = {
      app: {
        appName: 'Electron',
        source: 'fallback',
      },
      origin: null,
      repo: {
        name: 'app',
        rootPath: '/Users/alice/projects/work/app',
        vcs: 'git',
        source: 'cwd',
      },
      capturedAt: Date.now(),
    };

    const paths = ['work/slack', 'projects/alpha', 'electron/test'];
    const result = boostPathsByLocalContext(paths, snapshot);
    expect(result.boostedPaths).toEqual([]);
    expect(result.orderedPaths).toEqual(paths);
  });
});
