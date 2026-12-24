import { describe, it, expect } from 'vitest';
import { PasteGuard } from './pasteGuard';

describe('PasteGuard', () => {
  it('warns on known vault secrets with opaque handles and zero plaintext leakage', async () => {
    const guard = new PasteGuard();
    const secret = 'ProdDbPassword!2026#Secret';
    guard.rebuildVaultIndex([{ handle: 'void://work/prod-db', value: secret }]);

    const evalResult = await guard.evaluateClipboardPayload(`DB_PASS=${secret}`, {
      targetApp: 'ChatGPT',
      targetOrigin: 'https://chatgpt.com',
    });

    expect(evalResult.decision.action).toBe('warn');
    expect(evalResult.decision.matchedHandles).toEqual(['void://work/prod-db']);
    expect(evalResult.decision.detectedTypes).toContain('vault_secret');
    expect(evalResult.decision.targetApp).toBe('ChatGPT');
    expect(evalResult.decision.targetOrigin).toBe('https://chatgpt.com');
    expect(evalResult.redactedReplacement).toBe('DB_PASS={{VOID_REDACTED_1}}');
    expect(evalResult.handleSwapReplacement).toBe('DB_PASS=void://work/prod-db');
    expect(evalResult.decision.suggestedReplacement).toBe('DB_PASS=void://work/prod-db');
    // Crucial invariant: zero raw secret plaintext in decision object
    expect(JSON.stringify(evalResult.decision)).not.toContain(secret);
  });

  it('allows allowlisted destinations and allowlisted handles untouched', async () => {
    const guard = new PasteGuard();
    const secret = 'AllowedSecretValue!42';
    guard.rebuildVaultIndex([{ handle: 'void://work/site', value: secret }]);

    const byDest = await guard.evaluateClipboardPayload(secret, {
      targetApp: '1Password',
      isAllowlistedDestination: true,
    });
    expect(byDest.decision.action).toBe('allow');

    const byHandle = await guard.evaluateClipboardPayload(secret, {
      targetApp: 'Browser',
      targetOrigin: 'https://site.example.com',
      allowlistedHandles: ['void://work/site'],
    });
    expect(byHandle.decision.action).toBe('allow');
  });

  it('catches unstored API keys and redacts them cleanly', async () => {
    const guard = new PasteGuard();
    const fakeKey = 'ghp_1234567890abcdefghijklmnopqrstuv';
    const res = await guard.evaluateClipboardPayload(`Authorization: token ${fakeKey}`, {
      targetApp: 'Slack',
    });

    expect(res.decision.action).toBe('warn');
    expect(res.decision.matchedHandles).toEqual([]);
    expect(res.decision.detectedTypes).toContain('github_token');
    expect(res.redactedReplacement).toBe('Authorization: token {{VOID_REDACTED_1}}');
    expect(res.handleSwapReplacement).toBeUndefined();
    expect(JSON.stringify(res.decision)).not.toContain(fakeKey);
  });

  it('purges in-RAM vault fingerprints on lock/quit', async () => {
    const guard = new PasteGuard();
    const secret = 'EphemeralVaultSecret!99';
    guard.rebuildVaultIndex([{ handle: 'void://personal/key', value: secret }]);
    expect((await guard.getStatus()).hmacKeyActive).toBe(true);

    guard.purge();
    const status = await guard.getStatus();
    expect(status.hmacKeyActive).toBe(false);
    expect(status.indexedSecretCount).toBe(0);

    const afterPurge = await guard.evaluateClipboardPayload(secret, { targetApp: 'Discord' });
    expect(afterPurge.decision.action).toBe('allow');
  });
});
