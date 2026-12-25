import { describe, it, expect, vi } from 'vitest';
import { AiOrchestrator } from '../core/ai/orchestrator';
import type { AiProvider } from '../core/ai/types';
import type { CryptoHealthReport, VcsStatus } from '../core/types';
import type { SecurityPostureReport } from '../securityPosture';
import { askCryptoAdvisor, sanitizeCryptoAdvisorContext } from './cryptoAdvisor';

const classicalHealth: CryptoHealthReport = {
  provider: 'openpgp',
  available: true,
  version: '2.4.5',
  supportsPQ: false,
  checks: [
    {
      id: 'gpg-classical',
      severity: 'warn',
      message: 'RSA-4096 keys are not post-quantum resistant.',
    },
  ],
};

const cleanVcs: VcsStatus = {
  kind: 'jj',
  repoPath: '/Users/secret/path/vault',
  branch: 'main',
  clean: true,
  modifiedFiles: ['private-entry-name.age'],
  hasConflicts: false,
};

const postureReport: SecurityPostureReport = {
  overallStatus: 'warn',
  checkedAt: '2026-12-24T00:00:00.000Z',
  yubikey: { dec: 'off', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
  gpgAgent: {
    defaultCacheTtl: 600,
    maxCacheTtl: 7200,
    defaultCacheTtlExplicit: false,
    maxCacheTtlExplicit: false,
  },
  recipientCount: 1,
  algorithms: {
    available: true,
    algorithms: ['RSA-4096'],
    hasClassicalOnly: true,
    hasPostQuantum: false,
    keyCount: 1,
  },
  pinentryActive: false,
  checks: [
    {
      id: 'crypto-algorithms',
      title: 'Algorithm & Post-Quantum Readiness',
      severity: 'info',
      statusLabel: 'Classical',
      summary: 'Upgrade to Age PQ.',
    },
  ],
};

describe('cryptoAdvisor workflow', () => {
  it('strips repoPath and secret filenames from VcsStatus and never accesses private keys', () => {
    const ctx = sanitizeCryptoAdvisorContext(classicalHealth, cleanVcs, postureReport);
    const json = JSON.stringify(ctx);
    expect(json).not.toContain('/Users/secret/path/vault');
    expect(json).not.toContain('private-entry-name.age');
    expect(ctx.vcsStatus?.modifiedFileCount).toBe(1);
    expect(ctx.cryptoHealth?.supportsPQ).toBe(false);
  });

  it('answers PQ migration questions deterministically with MigrationWizard action', async () => {
    const res = await askCryptoAdvisor({
      question: 'Should I upgrade my vault to post-quantum encryption?',
      cryptoHealth: classicalHealth,
      vcsStatus: cleanVcs,
      postureReport,
    });

    expect(res.source).toBe('deterministic');
    expect(res.aiStatus).toBe('disabled');
    expect(res.privateKeysAccessed).toBe(false);
    expect(res.answer).toMatch(/Harvest-Now-Decrypt-Later|Age PQ/i);
    expect(res.actions.some((a) => a.kind === 'open-migration-wizard' && a.primary)).toBe(true);
    expect(res.actions.some((a) => a.kind === 'open-identity-manager')).toBe(true);
    expect(res.findings.some((f) => f.id === 'posture-yubikey-touch-off')).toBe(true);
  });

  it('blocks questions containing private keys or Tier-0 markers', async () => {
    await expect(
      askCryptoAdvisor({
        question: 'Check my key AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
        cryptoHealth: classicalHealth,
        vcsStatus: cleanVcs,
      })
    ).rejects.toThrow(/Tier-0|TIER_0_FORBIDDEN/i);
  });

  it('supports optional AI grounding with zero private keys or repo paths in payload', async () => {
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'local-runtime',
      },
    });
    const completeSpy = vi.fn().mockResolvedValue({
      answer: 'Your OpenPGP vault is classical-only; launch the Migration Wizard to add Age PQ.',
    });
    const provider: AiProvider = {
      id: 'local-advisor',
      kind: 'local-runtime',
      locality: 'on-device',
      capabilities: ['doc_qa'],
      isAvailable: async () => true,
      embed: async () => [],
      completeStructured: completeSpy,
      async *streamText() {},
    };
    orchestrator.registerProvider(provider);

    const res = await askCryptoAdvisor(
      {
        question: 'What should I fix first?',
        cryptoHealth: classicalHealth,
        vcsStatus: cleanVcs,
        postureReport,
      },
      { useAi: true, aiOrchestrator: orchestrator }
    );

    expect(res.source).toBe('ai');
    expect(res.aiStatus).toBe('used');
    expect(res.privateKeysAccessed).toBe(false);
    const [, userPayload] = completeSpy.mock.calls[0];
    expect(userPayload).not.toContain('/Users/secret/path/vault');
    expect(userPayload).not.toContain('private-entry-name.age');
    expect(res.actions.some((a) => a.kind === 'open-migration-wizard')).toBe(true);
  });
});
