import { describe, it, expect } from 'vitest';
import { buildGpgCliSuggestions, parseGpgKeyInspections } from './identityInventory';

describe('identityInventory', () => {
  it('parses subkey expiry/algorithm, handles r/d/i validity flags, and unescapes \\xHH UID sequences', () => {
    const pastEpoch = Math.floor(Date.now() / 1000) - 86400;
    const futureEpoch = Math.floor(Date.now() / 1000) + 365 * 86400;
    const colonOutput = [
      `sec:u:255:22:1111111111111111:1700000000:${futureEpoch}:::u:::scESC::::ed25519::`,
      'uid:u::::1700000000::HASH::Alice\\x3a Dev <alice@example.com>:',
      `ssb:e:255:18:2222222222222222:1700000000:${pastEpoch}:::::e:::::cv25519::`,
      `sec:r:4096:1:3333333333333333:1600000000:${futureEpoch}:::r:::scESC:::::::`,
      'uid:r::::1600000000::HASH::Revoked\\x20User <revoked@example.com>:',
      `sec:d:4096:1:4444444444444444:1600000000:${futureEpoch}:::d:::scESC:::::::`,
      'uid:d::::1600000000::HASH::Disabled User <disabled@example.com>:',
    ].join('\n');

    const keys = parseGpgKeyInspections(colonOutput, {
      recipientCount: 1,
      touchPolicy: { dec: 'off', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
    });

    expect(keys).toHaveLength(3);

    expect(keys[0].uid).toBe('Alice: Dev <alice@example.com>');
    expect(keys[0].algorithm).toBe('Ed25519');
    expect(keys[0].encryptionSubkeyAlgorithm).toBe('X25519');
    expect(keys[0].encryptionSubkeyExpired).toBe(true);
    expect(keys[0].expired).toBe(true);
    // Store-wide recipientCount & single-YubiKey touchPolicy must NOT be stamped onto individual keys.
    expect(keys[0].recipientCount).toBeUndefined();
    expect(keys[0].touchPolicy).toBeUndefined();

    expect(keys[1].uid).toBe('Revoked User <revoked@example.com>');
    expect(keys[1].status).toBe('revoked');

    expect(keys[2].uid).toBe('Disabled User <disabled@example.com>');
    expect(keys[2].status).toBe('disabled');
  });

  it('uses PowerShell-safe BACKUP_KEY_ID placeholder in CLI suggestions', () => {
    const suggestions = buildGpgCliSuggestions({ recipientCount: 1 });
    const backupCmd = suggestions.find((s) => s.label.toLowerCase().includes('backup'));
    expect(backupCmd?.command).toBe('gopass recipients add BACKUP_KEY_ID');
    expect(backupCmd?.command).not.toContain('<');
    expect(backupCmd?.command).not.toContain('>');
  });
});
