import { describe, it, expect, vi } from 'vitest';
import {
  AGE_PLUGIN_SPECS,
  YUBIKEY_PQ_CAVEAT,
  detectAgePlugins,
  getAgePluginSpec,
  identifyIdentityPlugin,
  identifyRecipientPlugin,
  isTouchPrompt,
  parseAgePluginPromptLine,
  type AgePluginCommandRunner,
} from './agePlugins';

describe('agePlugins', () => {
  it('defines specs for all four hardware plugins including YubiKey PQ caveat', () => {
    const names = AGE_PLUGIN_SPECS.map((s) => s.name);
    expect(names).toEqual(['yubikey', 'fido2-hmac', 'tpm', 'se']);

    const yubikey = getAgePluginSpec('yubikey');
    expect(yubikey.binary).toBe('age-plugin-yubikey');
    expect(yubikey.pqCaveat).toBe(YUBIKEY_PQ_CAVEAT);
    expect(yubikey.pqCaveat).toMatch(/ML-KEM/i);
    expect(yubikey.pqCaveat).toMatch(/PIN-protected software-hybrid/i);
  });

  it('identifies hardware plugin recipients and identities by prefix', () => {
    expect(identifyRecipientPlugin('age1yubikey1q0example')).toBe('yubikey');
    expect(identifyRecipientPlugin('age1fido2hmac1q0example')).toBe('fido2-hmac');
    expect(identifyRecipientPlugin('age1tpm1q0example')).toBe('tpm');
    expect(identifyRecipientPlugin('age1se1q0example')).toBe('se');
    expect(identifyRecipientPlugin('age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p')).toBeNull();
    expect(identifyRecipientPlugin('age1pq1example')).toBeNull();

    expect(identifyIdentityPlugin('AGE-PLUGIN-YUBIKEY-1ABC')).toBe('yubikey');
    expect(identifyIdentityPlugin('AGE-PLUGIN-FIDO2HMAC-1ABC')).toBe('fido2-hmac');
    expect(identifyIdentityPlugin('AGE-PLUGIN-TPM-1ABC')).toBe('tpm');
    expect(identifyIdentityPlugin('AGE-PLUGIN-SE-1ABC')).toBe('se');
    expect(identifyIdentityPlugin('AGE-SECRET-KEY-1ABC')).toBeNull();
  });

  it('detects available plugins, retries --help when --version fails, and reports setup guidance', async () => {
    const runner = vi.fn<Parameters<AgePluginCommandRunner>, ReturnType<AgePluginCommandRunner>>(
      async (binary, args) => {
        if (binary === 'age-plugin-yubikey' && args[0] === '--version') {
          return { exitCode: 0, stdout: 'age-plugin-yubikey 0.5.0\n', stderr: '' };
        }
        if (binary === 'age-plugin-fido2-hmac') {
          if (args[0] === '--version') {
            return { exitCode: 1, stdout: '', stderr: 'unknown flag --version' };
          }
          return { exitCode: 0, stdout: 'age-plugin-fido2-hmac v0.2.4 usage\n', stderr: '' };
        }
        const err = new Error(`spawn ${binary} ENOENT`) as NodeJS.ErrnoException;
        err.code = 'ENOENT';
        return { exitCode: 1, stdout: '', stderr: '', error: err };
      }
    );

    const results = await detectAgePlugins({ runner, platform: 'linux' });
    const byName = new Map(results.map((r) => [r.name, r]));

    expect(byName.get('yubikey')).toMatchObject({
      available: true,
      version: '0.5.0',
      platformSupported: true,
      pqCaveat: YUBIKEY_PQ_CAVEAT,
    });
    expect(byName.get('fido2-hmac')).toMatchObject({
      available: true,
      version: '0.2.4',
      platformSupported: true,
    });
    expect(byName.get('tpm')).toMatchObject({
      available: false,
      platformSupported: true,
    });
    expect(byName.get('tpm')?.setupGuide).toContain('age-plugin-tpm --generate');
    expect(byName.get('se')).toMatchObject({
      available: false,
      platformSupported: false,
    });
    expect(byName.get('se')?.setupGuide).toContain('age-plugin-se keygen');

    // Should not call --help after ENOENT
    const tpmCalls = runner.mock.calls.filter(([bin]) => bin === 'age-plugin-tpm');
    expect(tpmCalls).toHaveLength(1);
  });

  it('parses Gatekeeper prompt lines for secret, confirm, msg, and touch prompts', () => {
    const b64Pin = Buffer.from('Please enter your YubiKey PIN', 'utf8').toString('base64');
    expect(parseAgePluginPromptLine(`-> request-secret ${b64Pin}`, 'yubikey')).toMatchObject({
      kind: 'request-secret',
      message: 'Please enter your YubiKey PIN',
      plugin: 'yubikey',
    });

    const b64Yes = Buffer.from('Allow', 'utf8').toString('base64');
    const b64No = Buffer.from('Deny', 'utf8').toString('base64');
    expect(parseAgePluginPromptLine(`-> confirm ${b64Yes} ${b64No}`)).toMatchObject({
      kind: 'confirm',
      confirmLabel: 'Allow',
      rejectLabel: 'Deny',
    });

    const b64Touch = Buffer.from('Touch your YubiKey', 'utf8').toString('base64');
    expect(parseAgePluginPromptLine(`-> msg ${b64Touch}`)).toMatchObject({
      kind: 'touch',
      message: 'Touch your YubiKey',
      plugin: 'yubikey',
    });

    const b64Msg = Buffer.from('Using slot 1', 'utf8').toString('base64');
    expect(parseAgePluginPromptLine(`-> msg ${b64Msg}`, 'yubikey')).toMatchObject({
      kind: 'msg',
      message: 'Using slot 1',
      plugin: 'yubikey',
    });

    expect(parseAgePluginPromptLine('age-plugin-yubikey: Touch your YubiKey...')).toMatchObject({
      kind: 'touch',
      message: 'Touch your YubiKey...',
      plugin: 'yubikey',
    });

    expect(parseAgePluginPromptLine('age-plugin-fido2-hmac: Enter PIN for device:')).toMatchObject({
      kind: 'request-secret',
      plugin: 'fido2-hmac',
    });

    expect(parseAgePluginPromptLine('age-plugin-tpm: Continue? (y/n)')).toMatchObject({
      kind: 'confirm',
      plugin: 'tpm',
    });

    expect(parseAgePluginPromptLine('   ')).toBeNull();
    expect(parseAgePluginPromptLine('unrelated log line')).toBeNull();
    expect(isTouchPrompt('Please tap your security key')).toBe(true);
    expect(isTouchPrompt('Regular status output')).toBe(false);
  });
});
