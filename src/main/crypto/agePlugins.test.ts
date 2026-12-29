import { describe, it, expect, vi } from 'vitest';
import {
  AGE_PLUGIN_SPECS,
  YUBIKEY_PQ_CAVEAT,
  detectAgePlugins,
  formatC2spResponse,
  formatC2spStanza,
  getAgePluginSpec,
  identifyIdentityPlugin,
  identifyRecipientPlugin,
  isTouchPrompt,
  parseAgePluginPromptLine,
  parseC2spStanzas,
  type AgePluginCommandRunner,
} from './agePlugins';

describe('agePlugins', () => {
  it('defines specs for all four hardware plugins including YubiKey PQ caveat', () => {
    const names = AGE_PLUGIN_SPECS.map((s) => s.name);
    expect(names).toEqual(['yubikey', 'fido2-hmac', 'tpm', 'se']);

    const yubikey = getAgePluginSpec('yubikey');
    expect(yubikey.binary).toBe('age-plugin-yubikey');
    expect(yubikey.pqCaveat).toBe(YUBIKEY_PQ_CAVEAT);
    expect(yubikey.pqCaveat).toMatch(/age1tagpq1/i);
    expect(yubikey.pqCaveat).toMatch(/ML-KEM/i);
    expect(yubikey.pqCaveat).toMatch(/PIN-protected/i);
    expect(yubikey.pqCaveat).toMatch(/touch policy/i);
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
    expect(isTouchPrompt('Waiting for YubiKey...')).toBe(true);
    expect(isTouchPrompt('Waiting on the hardware key')).toBe(true);
    expect(isTouchPrompt('Please tap your YubiKey')).toBe(true);
    expect(isTouchPrompt('Tap the YubiKey')).toBe(true);
    expect(isTouchPrompt('Regular status output')).toBe(false);
    expect(isTouchPrompt('Wrong PIN')).toBe(false);
    expect(isTouchPrompt('Using slot 1')).toBe(false);
  });

  it('round-trips C2SP age-plugin multi-line stanzas and ok/fail responses', () => {
    // request-secret with multi-line > 64 char base64 body
    const longPrompt =
      'Please enter the 8-digit PIN for your YubiKey OpenPGP/PIV slot to unlock the vault identity.';
    const requestStanza = formatC2spStanza('request-secret', [], longPrompt);
    const parsedReq = parseC2spStanzas(requestStanza, 'yubikey');
    expect(parsedReq.remainder).toBe('');
    expect(parsedReq.stanzas).toHaveLength(1);
    expect(parsedReq.stanzas[0].tag).toBe('request-secret');
    expect(parsedReq.stanzas[0].text).toBe(longPrompt);
    expect(parsedReq.stanzas[0].prompt).toMatchObject({
      kind: 'request-secret',
      message: longPrompt,
      plugin: 'yubikey',
    });

    // Exact 48-byte body -> 64-char base64 line followed by empty terminating line
    const exact48 = 'A'.repeat(48);
    const exactStanza = formatC2spStanza('msg', [], exact48);
    expect(exactStanza.endsWith('\n\n')).toBe(true);
    const parsedExact = parseC2spStanzas(exactStanza);
    expect(parsedExact.remainder).toBe('');
    expect(parsedExact.stanzas[0].text).toBe(exact48);
    expect(parsedExact.stanzas[0].prompt).toMatchObject({ kind: 'msg', message: exact48 });

    // confirm with base64 yes/no args and touch msg stanza in one stream
    const yesArg = Buffer.from('Allow', 'utf8').toString('base64').replace(/=+$/, '');
    const noArg = Buffer.from('Deny', 'utf8').toString('base64').replace(/=+$/, '');
    const stream =
      formatC2spStanza('confirm', [yesArg, noArg], 'Approve decryption?') +
      formatC2spStanza('msg', [], 'Touch your YubiKey now');
    const parsedStream = parseC2spStanzas(stream);
    expect(parsedStream.stanzas).toHaveLength(2);
    expect(parsedStream.stanzas[0].prompt).toMatchObject({
      kind: 'confirm',
      confirmLabel: 'Allow',
      rejectLabel: 'Deny',
      message: 'Approve decryption?',
    });
    expect(parsedStream.stanzas[1].prompt).toMatchObject({
      kind: 'touch',
      message: 'Touch your YubiKey now',
      plugin: 'yubikey',
    });

    // Responses: ok with secret body, ok with arg, fail
    const okSecret = formatC2spResponse({ kind: 'ok', body: '123456' });
    const parsedOkSecret = parseC2spStanzas(okSecret);
    expect(parsedOkSecret.stanzas[0]).toMatchObject({ tag: 'ok', args: [], text: '123456' });

    const okYes = formatC2spResponse({ kind: 'ok', args: ['yes'] });
    expect(okYes).toBe('-> ok yes\n\n');
    expect(parseC2spStanzas(okYes).stanzas[0]).toMatchObject({ tag: 'ok', args: ['yes'], text: '' });

    const fail = formatC2spResponse({ kind: 'fail' });
    expect(fail).toBe('-> fail\n\n');
    expect(parseC2spStanzas(fail).stanzas[0]).toMatchObject({ tag: 'fail', args: [], text: '' });

    // Streaming partial stanza returns remainder without throwing
    const partial = '-> request-secret\n' + Buffer.from('Enter PIN', 'utf8').toString('base64').replace(/=+$/, '');
    const partialResult = parseC2spStanzas(partial);
    expect(partialResult.stanzas).toHaveLength(0);
    expect(partialResult.remainder).toBe(partial);

    // Rejects malformed stanza headers and non-base64 body lines
    expect(() => parseC2spStanzas('not-a-stanza\n\n')).toThrow(/Malformed C2SP/i);
    expect(() => parseC2spStanzas('-> msg\n!!!invalid!!!\n\n')).toThrow(/non-base64/i);
    expect(() => parseC2spStanzas(`-> msg\n${'a'.repeat(65)}\n\n`)).toThrow(/exceeds 64/i);
    expect(() => formatC2spStanza('ok', ['bad arg'])).toThrow(/Invalid C2SP/i);
  });
});
