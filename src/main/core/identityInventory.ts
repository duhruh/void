import type { CliCommandSuggestion, GpgKeyInspection, TouchPolicySummary } from './types';

function formatGpgAlgoCode(algoCode: string, bits: string, curve: string): string {
  const curveClean = curve.trim();
  const curveLower = curveClean.toLowerCase();
  if (/ml[-_]?kem|kyber|dilithium|ml[-_]?dsa|falcon|sphincs/i.test(curveClean)) {
    return curveClean;
  }
  switch (algoCode.trim()) {
    case '1':
    case '2':
    case '3':
      return bits ? `RSA-${bits}` : 'RSA';
    case '16':
    case '20':
      return bits ? `Elgamal-${bits}` : 'Elgamal';
    case '17':
      return bits ? `DSA-${bits}` : 'DSA';
    case '18':
      if (curveLower.includes('25519')) return 'X25519';
      return curveClean ? `ECDH (${curveClean})` : 'ECDH';
    case '19':
      return curveClean ? `ECDSA (${curveClean})` : 'ECDSA';
    case '22':
      if (curveLower.includes('ed448')) return 'Ed448';
      if (curveLower.includes('ed25519') || curveLower.includes('25519')) return 'Ed25519';
      return curveClean ? `EdDSA (${curveClean})` : 'EdDSA';
    default:
      return curveClean || (algoCode ? `Alg-${algoCode}` : 'Unknown');
  }
}

function unescapeGpgColonValue(raw: string): string {
  if (!raw || !raw.includes('\\x')) {
    return raw;
  }
  const bytes: number[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    if (raw[i] === '\\' && raw[i + 1] === 'x' && /^[0-9a-fA-F]{2}$/.test(raw.slice(i + 2, i + 4))) {
      bytes.push(parseInt(raw.slice(i + 2, i + 4), 16));
      i += 3;
    } else {
      const encoded = Buffer.from(raw[i], 'utf8');
      for (const b of encoded) {
        bytes.push(b);
      }
    }
  }
  return Buffer.from(bytes).toString('utf8');
}

function classifyGpgValidity(
  validity: string,
  expExpired: boolean
): 'valid' | 'expired' | 'revoked' | 'disabled' | 'invalid' {
  switch (validity.trim().toLowerCase()) {
    case 'r':
      return 'revoked';
    case 'd':
      return 'disabled';
    case 'i':
      return 'invalid';
    case 'e':
      return 'expired';
    default:
      return expExpired ? 'expired' : 'valid';
  }
}

function formatExpiration(rawEpoch: string): { expiration?: string; expired?: boolean } {
  const trimmed = rawEpoch.trim();
  if (!trimmed || trimmed === '0') {
    return { expiration: 'Never', expired: false };
  }
  const seconds = Number(trimmed);
  if (!Number.isFinite(seconds) || seconds <= 0) {
    return {};
  }
  const ms = seconds * 1000;
  const isoDate = new Date(ms).toISOString().slice(0, 10);
  return {
    expiration: isoDate,
    expired: ms < Date.now(),
  };
}

/**
 * Builds standard read-only CLI command suggestions for GPG / gopass maintenance.
 * Void intentionally keeps OpenPGP key mutations in the user's CLI.
 */
export function buildGpgCliSuggestions(options: {
  recipientCount: number | null;
  touchPolicy?: TouchPolicySummary;
  keyId?: string;
}): CliCommandSuggestion[] {
  const commands: CliCommandSuggestion[] = [];
  if (options.touchPolicy?.detected && (options.touchPolicy.dec === 'off' || options.touchPolicy.dec === 'cached' || options.touchPolicy.dec === 'cached-fixed')) {
    commands.push({
      label: 'Enforce YubiKey touch on decrypt (UIF)',
      command: 'ykman openpgp keys set-touch dec on',
    });
  }
  if (options.recipientCount !== null && options.recipientCount < 2) {
    commands.push({
      label: 'Add backup recovery recipient',
      command: 'gopass recipients add BACKUP_KEY_ID',
    });
  }
  commands.push({
    label: 'List GPG secret keys and expirations',
    command: 'gpg --list-secret-keys --keyid-format=long',
  });
  commands.push({
    label: 'Inspect YubiKey OpenPGP status',
    command: 'ykman openpgp info',
  });
  if (options.keyId) {
    commands.push({
      label: 'Edit key / extend expiration in GPG',
      command: `gpg --edit-key ${options.keyId}`,
    });
  }
  return commands;
}

/**
 * Parses `gpg --list-secret-keys --with-colons` (or `--list-keys --with-colons`) output
 * into read-only key inspection records including key ID, unescaped UID, algorithm,
 * expiration, validity status (`r`/`d`/`i`/`e`), encryption subkey details, and CLI commands.
 * Store-wide `recipientCount` and single-YubiKey `touchPolicy` are intentionally NOT stamped
 * onto unrelated individual keys.
 */
export function parseGpgKeyInspections(
  colonOutput: string,
  _options: {
    touchPolicy?: TouchPolicySummary;
    recipientCount?: number | null;
  } = {}
): GpgKeyInspection[] {
  if (!colonOutput || !colonOutput.trim()) {
    return [];
  }

  const keys: GpgKeyInspection[] = [];
  let current: {
    keyId: string;
    uid: string;
    algorithm: string;
    expiration?: string;
    expired?: boolean;
    validity?: string;
    status?: 'valid' | 'expired' | 'revoked' | 'disabled' | 'invalid';
    encryptionSubkeyAlgorithm?: string;
    encryptionSubkeyExpiration?: string;
    encryptionSubkeyExpired?: boolean;
    encryptionSubkeyRank?: number;
  } | null = null;

  const flush = (): void => {
    if (!current || !current.keyId) {
      return;
    }
    const effectiveExpired = Boolean(current.expired || current.encryptionSubkeyExpired);
    keys.push({
      keyId: current.keyId,
      uid: current.uid || '(no UID)',
      algorithm: current.algorithm || 'Unknown',
      ...(current.expiration !== undefined ? { expiration: current.expiration } : {}),
      ...(effectiveExpired ? { expired: true } : { expired: false }),
      ...(current.validity ? { validity: current.validity } : {}),
      ...(current.status ? { status: current.status } : {}),
      ...(current.encryptionSubkeyAlgorithm !== undefined
        ? { encryptionSubkeyAlgorithm: current.encryptionSubkeyAlgorithm }
        : {}),
      ...(current.encryptionSubkeyExpiration !== undefined
        ? { encryptionSubkeyExpiration: current.encryptionSubkeyExpiration }
        : {}),
      ...(current.encryptionSubkeyExpired !== undefined
        ? { encryptionSubkeyExpired: current.encryptionSubkeyExpired }
        : {}),
      cliCommands: buildGpgCliSuggestions({
        recipientCount: null,
        keyId: current.keyId,
      }),
    });
    current = null;
  };

  for (const rawLine of colonOutput.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(':');
    const recordType = parts[0];

    if (recordType === 'sec' || recordType === 'pub') {
      flush();
      const validity = parts[1] || '';
      const bits = parts[2] || '';
      const algoCode = parts[3] || '';
      const keyId = parts[4] || '';
      const expEpoch = parts[6] || '';
      const curve = parts[16] || '';
      const exp = formatExpiration(expEpoch);
      const status = classifyGpgValidity(validity, exp.expired === true);
      current = {
        keyId,
        uid: '',
        algorithm: formatGpgAlgoCode(algoCode, bits, curve),
        ...(exp.expiration !== undefined ? { expiration: exp.expiration } : {}),
        expired: status === 'expired' || exp.expired === true,
        ...(validity ? { validity } : {}),
        status,
      };
    } else if (recordType === 'uid' && current && !current.uid) {
      current.uid = unescapeGpgColonValue(parts[9] || '');
    } else if ((recordType === 'ssb' || recordType === 'sub') && current) {
      const capabilities = parts[11] || '';
      if (!/[eE]/.test(capabilities)) {
        continue;
      }
      const subValidity = parts[1] || '';
      const subBits = parts[2] || '';
      const subAlgoCode = parts[3] || '';
      const subExpEpoch = parts[6] || '';
      const subCurve = parts[16] || '';
      const subExp = formatExpiration(subExpEpoch);
      const subStatus = classifyGpgValidity(subValidity, subExp.expired === true);
      // Prefer a currently valid encryption subkey over revoked/expired older subkeys.
      const rank = subStatus === 'valid' ? 2 : subStatus === 'expired' ? 1 : 0;
      if (current.encryptionSubkeyRank === undefined || rank >= current.encryptionSubkeyRank) {
        current.encryptionSubkeyRank = rank;
        current.encryptionSubkeyAlgorithm = formatGpgAlgoCode(subAlgoCode, subBits, subCurve);
        current.encryptionSubkeyExpiration = subExp.expiration;
        current.encryptionSubkeyExpired = subStatus === 'expired' || subExp.expired === true;
      }
    }
  }

  flush();
  return keys;
}
