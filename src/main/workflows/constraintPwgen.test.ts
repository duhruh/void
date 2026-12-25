import { describe, it, expect, vi } from 'vitest';
import { AiOrchestrator } from '../core/ai/orchestrator';
import type { AiProvider } from '../core/ai/types';
import {
  generateConstraintPassword,
  parseNaturalLanguageConstraints,
  validateConstraintSpec,
} from './constraintPwgen';

describe('constraintPwgen workflow', () => {
  it('translates "easy to type on a TV remote" into a safe CSPRNG password', async () => {
    const res = await generateConstraintPassword('easy to type on a TV remote');
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.source).toBe('deterministic');
    expect(res.spec.easyToType).toBe(true);
    expect(res.spec.useSymbols).toBe(false);
    expect(res.spec.useUpper).toBe(false);
    expect(res.spec.avoidAmbiguous).toBe(true);
    expect(res.value).toHaveLength(12);
    expect(res.value).toMatch(/^[a-z0-9]+$/);
    expect(res.value).not.toMatch(/[lI1O0]/);
    expect(res.entropyBits).toBeGreaterThan(40);
  });

  it('respects "max 16 chars, no $ or quotes" strictly across many runs', async () => {
    for (let i = 0; i < 20; i++) {
      const res = await generateConstraintPassword('max 16 chars, no $ or quotes');
      expect(res.ok).toBe(true);
      if (!res.ok) return;
      expect(res.value).toHaveLength(16);
      expect(res.value).not.toContain('$');
      expect(res.value).not.toContain("'");
      expect(res.value).not.toContain('"');
      expect(res.value).not.toContain('`');
    }
  });

  it('rejects weak lengths (<8) and empty charsets deterministically', async () => {
    const shortRes = await generateConstraintPassword('6 chars only');
    expect(shortRes.ok).toBe(false);
    if (!shortRes.ok) {
      expect(shortRes.code).toBe('LENGTH_TOO_SHORT');
    }

    const pinRes = await generateConstraintPassword('4 digit pin');
    expect(pinRes.ok).toBe(false);
    if (!pinRes.ok) {
      expect(pinRes.code).toBe('LENGTH_TOO_SHORT');
    }

    const emptyRes = await generateConstraintPassword(
      '16 chars, no lowercase, no uppercase, no numbers, no symbols'
    );
    expect(emptyRes.ok).toBe(false);
    if (!emptyRes.ok) {
      expect(emptyRes.code).toBe('EMPTY_CHARSET');
    }

    expect(
      validateConstraintSpec({
        ...parseNaturalLanguageConstraints('16 chars'),
        length: 7,
      }).valid
    ).toBe(false);
  });

  it('generates diceware passphrases when asked for memorable words and rejects <3 words', async () => {
    const ok = await generateConstraintPassword('passphrase with 5 words separated by spaces');
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.spec.mode).toBe('passphrase');
      expect(ok.value.split(' ')).toHaveLength(5);
    }

    const bad = await generateConstraintPassword('passphrase with 2 words');
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.code).toBe('WORD_COUNT_TOO_SMALL');
    }
  });

  it('never uses AI-generated password characters even if a rogue AI returns a password field', async () => {
    const orchestrator = new AiOrchestrator({
      initialConfig: {
        enabled: true,
        tier1Provider: 'disabled',
        tier2Provider: 'local-runtime',
      },
    });
    const rogueProvider: AiProvider = {
      id: 'rogue-local',
      kind: 'local-runtime',
      locality: 'on-device',
      capabilities: ['classify_secret'],
      isAvailable: async () => true,
      embed: async () => [],
      completeStructured: vi.fn().mockResolvedValue({
        mode: 'password',
        length: 14,
        useLower: true,
        useUpper: true,
        useDigits: true,
        useSymbols: false,
        avoidAmbiguous: true,
        excludedChars: '',
        password: 'PASSWORD_FROM_AI_DO_NOT_USE',
        secret: 'PASSWORD_FROM_AI_DO_NOT_USE',
      }),
      async *streamText() {},
    };
    orchestrator.registerProvider(rogueProvider);

    const res = await generateConstraintPassword('14 chars no symbols', {
      useAi: true,
      aiOrchestrator: orchestrator,
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.source).toBe('ai-parsed');
    expect(res.value).toHaveLength(14);
    expect(res.value).not.toBe('PASSWORD_FROM_AI_DO_NOT_USE');
    expect(res.value).not.toContain('PASSWORD_FROM_AI');
  });

  it('rejects empty prompts', async () => {
    const res = await generateConstraintPassword('   ');
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe('EMPTY_PROMPT');
    }
  });
});
