import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type { AppConfig } from './config';
import type { RecipientInfo, YubiKeyAgeSlotInfo } from './core/types';
import { listMounts as defaultListMounts, type MountInfo } from './gopass';
import { getPinentryStatus as defaultGetPinentryStatus, type PinentryStatus } from './pinentryInstaller';
import { getToolDownloadUrl, refreshProcessPath, type InstallableToolId } from './toolInstaller';

export type PostureSeverity = 'pass' | 'warn' | 'risk' | 'info';

export type PostureActionKind =
  | 'fix-gpg-agent-ttl'
  | 'enable-pinentry-void'
  | 'set-yubikey-touch'
  | 'install-tool'
  | 'open-url'
  | 'upgrade-age-pq'
  | 'open-identity-manager';

export interface PostureAction {
  id: string;
  label: string;
  kind: PostureActionKind;
  toolId?: InstallableToolId;
  url?: string;
  variant?: 'contained' | 'outlined' | 'text';
  requiresAdminPin?: boolean;
}

export type YubiKeyTouchPolicy =
  | 'on'
  | 'fixed'
  | 'cached'
  | 'cached-fixed'
  | 'off'
  | 'unknown';

export interface YubiKeyTouchPolicies {
  dec: YubiKeyTouchPolicy;
  sig: YubiKeyTouchPolicy;
  aut: YubiKeyTouchPolicy;
  detected: boolean;
  ykmanAvailable: boolean;
  decSlotEmpty?: boolean;
  detail?: string;
}

export interface AgeVaultPostureSummary {
  id: string;
  alias: string;
  kind: 'void-native' | 'age-git';
  recipients: RecipientInfo[];
  isDefault?: boolean;
}

export interface GpgAgentConfigInfo {
  defaultCacheTtl: number;
  maxCacheTtl: number;
  defaultCacheTtlExplicit: boolean;
  maxCacheTtlExplicit: boolean;
}

export interface GpgAlgorithmInfo {
  available: boolean;
  algorithms: string[];
  hasClassicalOnly: boolean;
  hasPostQuantum: boolean;
  keyCount: number;
}

export interface PostureCheckItem {
  id: string;
  title: string;
  severity: PostureSeverity;
  statusLabel: string;
  summary: string;
  detail?: string;
  remediationCommand?: string;
  remediationHint?: string;
  actions?: PostureAction[];
}

export interface SecurityPostureReport {
  overallStatus: 'pass' | 'warn' | 'risk';
  checkedAt: string;
  checks: PostureCheckItem[];
  yubikey: YubiKeyTouchPolicies;
  gpgAgent: GpgAgentConfigInfo;
  recipientCount: number | null;
  algorithms: GpgAlgorithmInfo;
  pinentryActive: boolean;
}

export interface EvaluatePostureInputs {
  yubikey: YubiKeyTouchPolicies;
  gpgAgent: GpgAgentConfigInfo;
  recipientCount: number | null;
  algorithms: GpgAlgorithmInfo;
  pinentryStatus: PinentryStatus | null;
  ageVaults?: AgeVaultPostureSummary[];
  yubikeyAgeSlots?: YubiKeyAgeSlotInfo[];
  checkedAt?: string;
}

export interface SecurityPostureDeps {
  execCommand?: (
    file: string,
    args: string[],
    timeoutMs?: number
  ) => Promise<{ stdout: string; stderr: string }>;
  readFile?: (filePath: string) => string;
  existsSync?: (filePath: string) => boolean;
  listMounts?: () => Promise<MountInfo[]>;
  getPinentryStatus?: (config: AppConfig) => Promise<PinentryStatus>;
  getAgeVaults?: () => Promise<AgeVaultPostureSummary[]>;
  getYubiKeyAgeSlots?: () => Promise<YubiKeyAgeSlotInfo[]>;
  refreshPath?: () => Promise<void>;
  now?: () => string;
}

const DEFAULT_CACHE_TTL_SECONDS = 600;
const MAX_CACHE_TTL_SECONDS = 7200;
const RECOMMENDED_MAX_DEFAULT_TTL = 300;
const RECOMMENDED_MAX_TTL = 1800;
const CLI_TIMEOUT_MS = 5000;

function defaultExec(
  file: string,
  args: string[],
  timeoutMs: number = CLI_TIMEOUT_MS
): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) {
        const enriched = Object.assign(err, {
          stdout: stdout?.toString() || '',
          stderr: stderr?.toString() || '',
        });
        reject(enriched);
      } else {
        resolve({
          stdout: stdout?.toString() || '',
          stderr: stderr?.toString() || '',
        });
      }
    });
  });
}

function normalizeTouchPolicy(raw: string): YubiKeyTouchPolicy {
  const normalized = raw.trim().toLowerCase().replace(/\s+/g, '-');
  if (normalized === 'on') return 'on';
  if (normalized === 'fixed') return 'fixed';
  if (normalized === 'cached-fixed') return 'cached-fixed';
  if (normalized === 'cached') return 'cached';
  if (normalized === 'off') return 'off';
  return 'unknown';
}

/**
 * Parses `ykman openpgp info` stdout (supporting both ykman v5 `Touch policies:` blocks
 * and ykman v6 per-slot sections with `Touch policy:` / `No key stored in slot`).
 */
export function parseYkmanOpenPgpInfo(stdout: string): {
  dec: YubiKeyTouchPolicy;
  sig: YubiKeyTouchPolicy;
  aut: YubiKeyTouchPolicy;
  decSlotEmpty?: boolean;
} {
  const result: {
    dec: YubiKeyTouchPolicy;
    sig: YubiKeyTouchPolicy;
    aut: YubiKeyTouchPolicy;
    decSlotEmpty?: boolean;
  } = {
    dec: 'unknown',
    sig: 'unknown',
    aut: 'unknown',
  };

  if (!stdout || !stdout.trim()) {
    return result;
  }

  const lines = stdout.split(/\r?\n/);
  let inTouchSection = false;
  let seenPolicyLine = false;
  let activeV6Slot: 'sig' | 'dec' | 'aut' | null = null;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      if (inTouchSection && seenPolicyLine) {
        inTouchSection = false;
      }
      continue;
    }

    // ykman v5 header (only matches a standalone header line with no inline policy value)
    if (/^touch\s+polic(?:y|ies)\s*:\s*$/i.test(trimmed)) {
      inTouchSection = true;
      seenPolicyLine = false;
      activeV6Slot = null;
      continue;
    }

    // ykman v6 per-slot section headers (e.g. "Signature key", "Decryption key", "Authentication key")
    const v6HeaderMatch = trimmed.match(/^(signature|decryption|encryption|authentication|attestation)\s+key\s*:?$/i);
    if (v6HeaderMatch && !inTouchSection) {
      const slotName = v6HeaderMatch[1].toLowerCase();
      if (slotName.startsWith('sig')) activeV6Slot = 'sig';
      else if (slotName.startsWith('dec') || slotName.startsWith('enc')) activeV6Slot = 'dec';
      else if (slotName.startsWith('aut')) activeV6Slot = 'aut';
      else activeV6Slot = null;
      continue;
    }

    if (activeV6Slot) {
      if (/^no key stored in slot/i.test(trimmed)) {
        if (activeV6Slot === 'dec') {
          result.decSlotEmpty = true;
        }
        continue;
      }
      const v6TouchMatch = trimmed.match(/^touch\s+policy\s*[:=]\s*([a-z\s-]+)$/i);
      if (v6TouchMatch) {
        result[activeV6Slot] = normalizeTouchPolicy(v6TouchMatch[1]);
        if (activeV6Slot === 'dec') {
          result.decSlotEmpty = false;
        }
        continue;
      }
      // Unindented non-matching header resets v6 slot context
      if (!/^\s+/.test(rawLine) && !/^(key slot|fingerprint|algorithm|origin|created)\b/i.test(trimmed)) {
        activeV6Slot = null;
      }
    }

    const isIndented = /^\s+/.test(rawLine);
    if (inTouchSection && !isIndented && trimmed.includes(':')) {
      inTouchSection = false;
    }

    const inlineTouchMatch = trimmed.match(
      /^(sig(?:n(?:ature)?)?|dec(?:rypt(?:ion)?)?|enc(?:rypt(?:ion)?)?|aut(?:h(?:enticate|entication)?)?)\s+(?:key\s+)?touch\s+policy\s*[:=]\s*([a-z\s-]+)$/i
    );

    const sectionMatch = inTouchSection
      ? trimmed.match(
          /^(signature(?:\s+key)?|sig|sign|encryption(?:\s+key)?|decryption(?:\s+key)?|enc|dec|decrypt|authentication(?:\s+key)?|auth|aut)\s*[:=]?\s+(on|fixed|cached[\s-]+fixed|cached|off)$/i
        )
      : null;

    const match = inlineTouchMatch || sectionMatch;
    if (!match) {
      continue;
    }

    if (sectionMatch) {
      seenPolicyLine = true;
    }

    const label = match[1].toLowerCase();
    const policy = normalizeTouchPolicy(match[2]);

    if (label.startsWith('sig')) {
      result.sig = policy;
    } else if (label.startsWith('dec') || label.startsWith('enc')) {
      result.dec = policy;
      result.decSlotEmpty = false;
    } else if (label.startsWith('aut')) {
      result.aut = policy;
    }
  }

  return result;
}

/**
 * Parses `gpg-agent.conf` content for `default-cache-ttl` and `max-cache-ttl`,
 * ignoring comment lines (`#`) and applying GnuPG defaults (600s / 7200s).
 */
export function parseGpgAgentConf(content: string): GpgAgentConfigInfo {
  let defaultCacheTtl = DEFAULT_CACHE_TTL_SECONDS;
  let maxCacheTtl = MAX_CACHE_TTL_SECONDS;
  let defaultCacheTtlExplicit = false;
  let maxCacheTtlExplicit = false;

  if (!content) {
    return {
      defaultCacheTtl,
      maxCacheTtl,
      defaultCacheTtlExplicit,
      maxCacheTtlExplicit,
    };
  }

  const cleaned = content.replace(/^\uFEFF/, '');
  for (const line of cleaned.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) {
      continue;
    }
    const match = trimmed.match(/^(default-cache-ttl|max-cache-ttl)\s+(\d+)(?:\s+#.*)?$/i);
    if (!match) {
      continue;
    }
    const directive = match[1].toLowerCase();
    const value = parseInt(match[2], 10);
    if (!Number.isFinite(value) || value < 0) {
      continue;
    }
    if (directive === 'default-cache-ttl') {
      defaultCacheTtl = value;
      defaultCacheTtlExplicit = true;
    } else if (directive === 'max-cache-ttl') {
      maxCacheTtl = value;
      maxCacheTtlExplicit = true;
    }
  }

  return {
    defaultCacheTtl,
    maxCacheTtl,
    defaultCacheTtlExplicit,
    maxCacheTtlExplicit,
  };
}

/**
 * Reads `.gpg-id` from the root password store directory, trims comments/blank lines,
 * and returns the deduplicated recipient count (or `null` if unavailable).
 */
export function countStoreRecipients(
  storeDir: string,
  fsDeps?: {
    existsSync?: (filePath: string) => boolean;
    readFile?: (filePath: string) => string;
  }
): number | null {
  if (!storeDir) {
    return null;
  }
  const exists = fsDeps?.existsSync || fs.existsSync;
  const read = fsDeps?.readFile || ((filePath: string) => fs.readFileSync(filePath, 'utf-8'));

  try {
    const gpgIdPath = path.join(storeDir, '.gpg-id');
    if (!exists(gpgIdPath)) {
      return null;
    }
    const content = read(gpgIdPath).replace(/^\uFEFF/, '');
    const recipients = new Set<string>();
    for (const rawLine of content.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) {
        continue;
      }
      recipients.add(trimmed.toLowerCase());
    }
    return recipients.size;
  } catch {
    return null;
  }
}

const PQ_ALGORITHM_PATTERN = /ml[-_]?kem|kyber|dilithium|ml[-_]?dsa|falcon|sphincs|age1pq1|\bpqc?\b/i;

function formatGpgAlgorithmLabel(algoCode: string, bits: string, curve: string): string {
  const code = algoCode.trim();
  const curveClean = curve.trim();
  const curveLower = curveClean.toLowerCase();

  if (PQ_ALGORITHM_PATTERN.test(curveClean)) {
    return curveClean;
  }

  switch (code) {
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
      if (curveClean) return `ECDH (${curveClean})`;
      return 'ECDH';
    case '19':
      if (curveClean) return `ECDSA (${curveClean})`;
      return 'ECDSA';
    case '22':
      if (curveLower.includes('ed448')) return 'Ed448';
      if (curveLower.includes('ed25519') || curveLower.includes('25519')) return 'Ed25519';
      return curveClean ? `EdDSA (${curveClean})` : 'EdDSA';
    default:
      if (curveClean) return curveClean;
      return code ? `Alg-${code}` : 'Unknown';
  }
}

/**
 * Parses `gpg --list-secret-keys --with-colons` (or `--list-keys`) output to inspect
 * key algorithm families and assess classical vs. hybrid post-quantum readiness.
 */
export function parseGpgAlgorithms(colonOutput: string): GpgAlgorithmInfo {
  if (!colonOutput || !colonOutput.trim()) {
    return {
      available: false,
      algorithms: [],
      hasClassicalOnly: false,
      hasPostQuantum: false,
      keyCount: 0,
    };
  }

  const labels = new Set<string>();
  let keyCount = 0;
  let hasPostQuantum = false;

  for (const rawLine of colonOutput.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const parts = line.split(':');
    const recordType = parts[0];
    if (recordType !== 'sec' && recordType !== 'ssb' && recordType !== 'pub' && recordType !== 'sub') {
      continue;
    }

    const validity = parts[1] || '';
    if (validity === 'r' || validity === 'e') {
      continue;
    }

    if (recordType === 'sec' || recordType === 'pub') {
      keyCount += 1;
    }

    const bits = parts[2] || '';
    const algoCode = parts[3] || '';
    const curve = parts[16] || '';
    if (!algoCode && !curve) {
      continue;
    }

    const label = formatGpgAlgorithmLabel(algoCode, bits, curve);
    labels.add(label);
    if (PQ_ALGORITHM_PATTERN.test(label) || PQ_ALGORITHM_PATTERN.test(curve)) {
      hasPostQuantum = true;
    }
  }

  const algorithms = Array.from(labels);
  return {
    available: algorithms.length > 0 || keyCount > 0,
    algorithms,
    hasClassicalOnly: algorithms.length > 0 && !hasPostQuantum,
    hasPostQuantum,
    keyCount,
  };
}

/**
 * Pure evaluator converting collected hardware, GPG agent, recipient, algorithm,
 * and pinentry probes into an actionable SecurityPostureReport.
 */
export function evaluateSecurityPosture(inputs: EvaluatePostureInputs): SecurityPostureReport {
  const { yubikey, gpgAgent, recipientCount, algorithms, pinentryStatus, ageVaults = [], yubikeyAgeSlots = [] } = inputs;
  const activeAgeVault = ageVaults.find((v) => v.isDefault) ?? ageVaults[0];
  const activeAgeRecipients = activeAgeVault?.recipients ?? [];
  const activeAgeHasPq = activeAgeRecipients.some(
    (r) => r.isPostQuantum || r.kind === 'age-pq' || r.id.toLowerCase().startsWith('age1pq1') || r.id.toLowerCase().startsWith('age1tagpq1')
  );
  const activeAgeHasClassical = activeAgeRecipients.some(
    (r) => !(r.isPostQuantum || r.kind === 'age-pq' || r.id.toLowerCase().startsWith('age1pq1') || r.id.toLowerCase().startsWith('age1tagpq1'))
  );
  const activeAgeUsesYubiKey = activeAgeRecipients.some((r) => {
    const lower = r.id.toLowerCase();
    return lower.startsWith('age1tagpq1') || lower.startsWith('age1tag1') || lower.startsWith('age1yubikey1');
  });
  const matchingAgeYkSlot = activeAgeUsesYubiKey
    ? yubikeyAgeSlots.find((s) => activeAgeRecipients.some((r) => r.id.toLowerCase() === s.recipient.toLowerCase()))
    : undefined;
  const checks: PostureCheckItem[] = [];

  // 1. YubiKey Touch Policy (Age/PIV-aware when active vault uses YubiKey, plus OpenPGP)
  if (matchingAgeYkSlot) {
    const touch = (matchingAgeYkSlot.touchPolicy || '').toLowerCase();
    const pin = (matchingAgeYkSlot.pinPolicy || '').toLowerCase();
    const detail = `Age PIV Slot ${matchingAgeYkSlot.slot || '?'} · Touch: ${touch || 'unknown'} · PIN: ${pin || 'unknown'}`;
    if (touch === 'always' && (pin === 'once' || pin === 'always')) {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'pass',
        statusLabel: 'Pass',
        summary: `YubiKey Age/PIV slot requires physical touch (${touch}) and PIN (${pin}) to unlock your vault.`,
        detail,
      });
    } else if (touch === 'never') {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'risk',
        statusLabel: 'Risk',
        summary: 'Your YubiKey Age/PIV slot does not require physical touch. Local processes could unlock silently while the PIN is cached.',
        detail,
      });
    } else {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'warn',
        statusLabel: 'Warning',
        summary: `YubiKey Age/PIV slot touch policy is "${touch || 'unknown'}" (recommended: "always") and PIN policy is "${pin || 'unknown'}" (recommended: "once").`,
        detail,
      });
    }
  } else if (!yubikey.ykmanAvailable) {
    checks.push({
      id: 'yubikey-touch',
      title: 'YubiKey Touch Policy (UIF)',
      severity: 'info',
      statusLabel: 'ykman missing',
      summary: 'Install YubiKey Manager (ykman) to audit OpenPGP hardware touch policies.',
      remediationHint: 'If you use a YubiKey, install ykman so Void can verify touch-to-decrypt protection.',
      actions: [
        {
          id: 'install-ykman',
          label: 'Install ykman',
          kind: 'install-tool',
          toolId: 'ykman',
          variant: 'contained',
        },
        {
          id: 'download-ykman',
          label: 'Download Page',
          kind: 'open-url',
          url: getToolDownloadUrl('ykman'),
          variant: 'outlined',
        },
      ],
    });
  } else if (!yubikey.detected) {
    checks.push({
      id: 'yubikey-touch',
      title: 'YubiKey Touch Policy (UIF)',
      severity: 'info',
      statusLabel: 'Not detected',
      summary: 'No connected YubiKey with an accessible OpenPGP applet was detected.',
      detail: yubikey.detail,
    });
  } else {
    const detail = `Decrypt: ${yubikey.dec} · Sign: ${yubikey.sig} · Authenticate: ${yubikey.aut}`;
    if (yubikey.dec === 'off') {
      const pinCached = gpgAgent.defaultCacheTtl > 0;
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'risk',
        statusLabel: 'Risk',
        summary: pinCached
          ? 'Decrypt touch policy is OFF while gpg-agent PIN caching is enabled. Local processes or AI agents can silently decrypt secrets without physical confirmation.'
          : 'Decrypt touch policy is OFF. Physical touch is not required before OpenPGP decryption.',
        detail,
        remediationCommand: 'ykman openpgp keys set-touch dec on',
        remediationHint: 'Use "fixed" instead of "on" to permanently lock the touch requirement against accidental changes.',
        actions: [
          {
            id: 'set-yubikey-touch',
            label: 'Require Touch on Decrypt',
            kind: 'set-yubikey-touch',
            variant: 'contained',
            requiresAdminPin: true,
          },
        ],
      });
    } else if (yubikey.dec === 'cached' || yubikey.dec === 'cached-fixed') {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'warn',
        statusLabel: 'Warning',
        summary: `Decrypt touch policy is "${yubikey.dec}", allowing repeated silent decryptions for ~15s after a single touch.`,
        detail,
        remediationCommand: 'ykman openpgp keys set-touch dec on',
        remediationHint: 'Switch to "on" or "fixed" to require a physical touch for every decryption.',
        actions: [
          {
            id: 'set-yubikey-touch',
            label: 'Require Touch on Decrypt',
            kind: 'set-yubikey-touch',
            variant: 'contained',
            requiresAdminPin: true,
          },
        ],
      });
    } else if (yubikey.dec === 'on' || yubikey.dec === 'fixed') {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'pass',
        statusLabel: 'Pass',
        summary: `Decrypt touch policy is enforced (${yubikey.dec}). Physical presence is required for each decryption.`,
        detail,
      });
    } else if (yubikey.decSlotEmpty) {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'info',
        statusLabel: 'No OpenPGP Key',
        summary: 'No OpenPGP decryption key is stored on this YubiKey. That is completely fine if you use Age PQ on PIV instead of GPG.',
        detail,
      });
    } else {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'info',
        statusLabel: 'Unknown',
        summary:
          'Void could not parse the OpenPGP decryption touch policy from your version of ykman. Requiring touch ensures malware or AI agents cannot silently decrypt while your YubiKey is plugged in.',
        detail,
        remediationCommand: 'ykman openpgp keys set-touch dec on',
        remediationHint:
          'Run the command above (or click Require Touch on Decrypt below) with your OpenPGP Admin PIN to enforce physical touch.',
        actions: [
          {
            id: 'set-yubikey-touch',
            label: 'Require Touch on Decrypt',
            kind: 'set-yubikey-touch',
            variant: 'outlined',
            requiresAdminPin: true,
          },
        ],
      });
    }
  }

  // 2. GPG Agent PIN Cache TTL
  const defaultTooLong = gpgAgent.defaultCacheTtl > RECOMMENDED_MAX_DEFAULT_TTL;
  const maxTooLong = gpgAgent.maxCacheTtl > RECOMMENDED_MAX_TTL;
  const defaultSource = gpgAgent.defaultCacheTtlExplicit ? 'configured' : 'default';
  const maxSource = gpgAgent.maxCacheTtlExplicit ? 'configured' : 'default';
  const ttlDetail = `default-cache-ttl: ${gpgAgent.defaultCacheTtl}s (${defaultSource}) · max-cache-ttl: ${gpgAgent.maxCacheTtl}s (${maxSource})`;

  if (defaultTooLong || maxTooLong) {
    const remediationLines: string[] = [];
    if (defaultTooLong) remediationLines.push('default-cache-ttl 60');
    if (maxTooLong) remediationLines.push('max-cache-ttl 300');
    checks.push({
      id: 'gpg-agent-ttl',
      title: 'GPG Agent PIN Cache TTL',
      severity: 'warn',
      statusLabel: 'Warning',
      summary: 'Long PIN cache TTL increases the window during which local processes or agents can silently access decrypted keys.',
      detail: ttlDetail,
      remediationCommand: remediationLines.join('\n'),
      remediationHint: 'Add to gpg-agent.conf, then run: gpgconf --reload gpg-agent',
      actions: [
        {
          id: 'fix-gpg-agent-ttl',
          label: 'Update GPG Agent PIN Cache TTL',
          kind: 'fix-gpg-agent-ttl',
          variant: 'contained',
        },
      ],
    });
  } else {
    checks.push({
      id: 'gpg-agent-ttl',
      title: 'GPG Agent PIN Cache TTL',
      severity: 'pass',
      statusLabel: 'Pass',
      summary: 'GPG agent PIN cache TTLs are within hardened limits.',
      detail: ttlDetail,
    });
  }

  // 3. Vault Recipient Redundancy (vault-aware: inspects active Age vault if mounted, else .gpg-id)
  const effectiveRecipientCount = activeAgeVault ? activeAgeRecipients.length : recipientCount;
  const recipientSource = activeAgeVault ? `vault "${activeAgeVault.alias}"` : 'root .gpg-id';

  if (effectiveRecipientCount === null) {
    checks.push({
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'info',
      statusLabel: 'Unknown',
      summary: 'Could not read .gpg-id from the root password store directory.',
    });
  } else if (effectiveRecipientCount === 0) {
    checks.push({
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'warn',
      statusLabel: 'Warning',
      summary: `No recipients were found in ${recipientSource}.`,
      remediationCommand: activeAgeVault ? undefined : 'gopass recipients add <key-id>',
      actions: [
        {
          id: 'open-identity-manager',
          label: 'Manage Keys & Recipients',
          kind: 'open-identity-manager',
          variant: 'outlined',
        },
      ],
    });
  } else if (effectiveRecipientCount === 1) {
    const actions: PostureAction[] = [];
    if (!activeAgeVault) {
      actions.push({
        id: 'upgrade-age-pq-recovery',
        label: 'Upgrade to Age PQ (Adds Recovery Key)',
        kind: 'upgrade-age-pq',
        variant: 'outlined',
      });
    }
    actions.push({
      id: 'open-identity-manager',
      label: 'Manage Keys & Recipients',
      kind: 'open-identity-manager',
      variant: 'outlined',
    });
    checks.push({
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'warn',
      statusLabel: 'Single Key',
      summary:
        'Your vault is encrypted to 1 key. That is common for personal setups and does not weaken encryption, but if you lose this key or YubiKey, your passwords cannot be recovered. Best practice is adding an offline recovery key.',
      detail: `1 recipient configured in ${recipientSource}`,
      remediationCommand: activeAgeVault ? undefined : 'gopass recipients add <backup-key-id>',
      remediationHint: 'Add an offline recovery key or secondary hardware key so you are never locked out.',
      actions,
    });
  } else {
    checks.push({
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'pass',
      statusLabel: 'Pass',
      summary: `Multi-recipient vault configured with ${effectiveRecipientCount} recipients for recovery redundancy.`,
      detail: `${effectiveRecipientCount} recipients configured in ${recipientSource}`,
    });
  }

  // 4. Algorithm / Post-Quantum Readiness (vault-aware)
  if (activeAgeVault && activeAgeRecipients.length > 0) {
    if (activeAgeHasPq && !activeAgeHasClassical) {
      const suites = Array.from(
        new Set(activeAgeRecipients.map((r) => r.algorithm || (r.id.toLowerCase().startsWith('age1tagpq1') ? 'mlkem768-p256-tag' : 'mlkem768-x25519')))
      );
      checks.push({
        id: 'crypto-algorithms',
        title: 'Algorithm & Post-Quantum Readiness',
        severity: 'pass',
        statusLabel: 'PQ Ready',
        summary: `Active vault "${activeAgeVault.alias}" uses hybrid post-quantum encryption for all recipients.`,
        detail: `Format: ${activeAgeVault.kind} · Suites: ${suites.join(', ')}`,
      });
    } else if (activeAgeHasPq && activeAgeHasClassical) {
      checks.push({
        id: 'crypto-algorithms',
        title: 'Algorithm & Post-Quantum Readiness',
        severity: 'warn',
        statusLabel: 'Mixed PQ + Classical',
        summary:
          `Vault "${activeAgeVault.alias}" mixes post-quantum and classical recipients. A future quantum attacker only needs to break the classical recipient stanza — replace classical keys with age1pq1... or age1tagpq1... for full protection.`,
        detail: `${activeAgeRecipients.length} recipients (${activeAgeRecipients.filter((r) => !r.isPostQuantum).length} classical)`,
        actions: [
          {
            id: 'open-identity-manager',
            label: 'Manage Keys & Recipients',
            kind: 'open-identity-manager',
            variant: 'outlined',
          },
        ],
      });
    } else {
      checks.push({
        id: 'crypto-algorithms',
        title: 'Algorithm & Post-Quantum Readiness',
        severity: 'info',
        statusLabel: 'Classical · Upgrade Recommended',
        summary:
          'Safe against today’s computers, but classical age keys are exposed to future Harvest-Now-Decrypt-Later attacks. Add a hybrid post-quantum (age1pq1... / age1tagpq1...) recipient and rotate.',
        detail: `Format: ${activeAgeVault.kind} · Classical recipients only`,
        actions: [
          {
            id: 'open-identity-manager',
            label: 'Manage Keys & Recipients',
            kind: 'open-identity-manager',
            variant: 'outlined',
          },
        ],
      });
    }
  } else if (!algorithms.available || algorithms.algorithms.length === 0) {
    checks.push({
      id: 'crypto-algorithms',
      title: 'Algorithm & Post-Quantum Readiness',
      severity: 'info',
      statusLabel: 'Unknown',
      summary: 'No GPG secret key algorithm information was detected.',
    });
  } else if (algorithms.hasPostQuantum) {
    checks.push({
      id: 'crypto-algorithms',
      title: 'Algorithm & Post-Quantum Readiness',
      severity: 'pass',
      statusLabel: 'PQ Ready',
      summary: 'Hybrid post-quantum cryptography detected.',
      detail: `Detected: ${algorithms.algorithms.join(', ')}`,
    });
  } else {
    checks.push({
      id: 'crypto-algorithms',
      title: 'Algorithm & Post-Quantum Readiness',
      severity: 'info',
      statusLabel: 'Classical · Upgrade Recommended',
      summary:
        'Safe against today’s computers, but Git history encrypted with classical RSA/ECC is exposed to future Harvest-Now-Decrypt-Later (quantum) attacks. Upgrading to Void Native (Age PQ) adds quantum-resistant encryption, hides secret filenames, and sets up offline recovery keys — without touching or deleting your current GPG vault.',
      detail: `Detected: ${algorithms.algorithms.join(', ')} · Target: age1pq1... / age1tagpq1... (ML-KEM-768 hybrid)`,
      actions: [
        {
          id: 'upgrade-age-pq',
          label: 'Upgrade to Age PQ (Non-Destructive)',
          kind: 'upgrade-age-pq',
          variant: 'outlined',
        },
      ],
    });
  }

  // 5. pinentry-void Status
  const pinentryActive = Boolean(pinentryStatus?.active);
  if (!pinentryStatus) {
    checks.push({
      id: 'pinentry-void',
      title: 'Void Pinentry Integration',
      severity: 'info',
      statusLabel: 'Unknown',
      summary: 'Could not verify whether pinentry-void is active.',
    });
  } else if (!pinentryStatus.gpgAvailable) {
    checks.push({
      id: 'pinentry-void',
      title: 'Void Pinentry Integration',
      severity: 'info',
      statusLabel: 'No GPG',
      summary: 'GnuPG (gpgconf) was not detected on PATH.',
      actions: [
        {
          id: 'install-gnupg',
          label: 'Install GnuPG',
          kind: 'install-tool',
          toolId: 'gnupg',
          variant: 'outlined',
        },
        {
          id: 'download-gnupg',
          label: 'Download GnuPG',
          kind: 'open-url',
          url: getToolDownloadUrl('gnupg'),
          variant: 'text',
        },
      ],
    });
  } else if (pinentryStatus.active) {
    checks.push({
      id: 'pinentry-void',
      title: 'Void Pinentry Integration',
      severity: 'pass',
      statusLabel: 'Active',
      summary: 'pinentry-void is active as your default GPG passphrase prompt.',
    });
  } else {
    checks.push({
      id: 'pinentry-void',
      title: 'Void Pinentry Integration',
      severity: 'warn',
      statusLabel: 'Inactive',
      summary: 'pinentry-void is not currently configured as the active gpg-agent pinentry program.',
      remediationHint: 'Enable "Use Void Pinentry as default GPG prompt" in Settings and save.',
      actions: [
        {
          id: 'enable-pinentry-void',
          label: 'Enable Void Pinentry',
          kind: 'enable-pinentry-void',
          variant: 'contained',
        },
      ],
    });
  }

  let overallStatus: 'pass' | 'warn' | 'risk' = 'pass';
  if (checks.some((c) => c.severity === 'risk')) {
    overallStatus = 'risk';
  } else if (checks.some((c) => c.severity === 'warn')) {
    overallStatus = 'warn';
  }

  return {
    overallStatus,
    checkedAt: inputs.checkedAt || new Date().toISOString(),
    checks,
    yubikey,
    gpgAgent,
    recipientCount,
    algorithms,
    pinentryActive,
  };
}

function uifCodeToPolicy(code: string): YubiKeyTouchPolicy {
  switch (code) {
    case '0':
    case '00':
      return 'off';
    case '1':
    case '01':
      return 'on';
    case '2':
    case '02':
      return 'fixed';
    case '3':
    case '03':
      return 'cached';
    case '4':
    case '04':
      return 'cached-fixed';
    default:
      return 'unknown';
  }
}

/**
 * Parses OpenPGP User Interaction Flag (UIF) touch policies from either:
 * - `gpg-connect-agent "SCD GETATTR UIF" /bye` (`S UIF-1 %00+`, `S UIF-2 %01+`, `S UIF-3 %00+`)
 * - `gpg --card-status --with-colons` (`uif:<sig>:<dec>:<aut>:`)
 *
 * Queries scdaemon directly so it succeeds even when Windows scdaemon holds an
 * exclusive PC/SC lock that blocks `ykman openpgp info`.
 */
export function parseGpgCardUif(stdout: string): {
  dec: YubiKeyTouchPolicy;
  sig: YubiKeyTouchPolicy;
  aut: YubiKeyTouchPolicy;
  detected: boolean;
} {
  let sig: YubiKeyTouchPolicy = 'unknown';
  let dec: YubiKeyTouchPolicy = 'unknown';
  let aut: YubiKeyTouchPolicy = 'unknown';

  if (stdout) {
    for (const rawLine of stdout.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;

      // gpg-connect-agent: "S UIF-1 %00+", "S UIF-2 %01+", "S UIF-3 %00+"
      const scdMatch = line.match(/^S\s+UIF-([123])\s+%(0[0-4])/i);
      if (scdMatch) {
        const slot = scdMatch[1];
        const policy = uifCodeToPolicy(scdMatch[2]);
        if (slot === '1') sig = policy;
        else if (slot === '2') dec = policy;
        else if (slot === '3') aut = policy;
        continue;
      }

      // gpg --card-status --with-colons: "uif:0:1:0:"
      const colonMatch = line.match(/^uif:([0-4]?):([0-4]?):([0-4]?)(?::|$)/i);
      if (colonMatch) {
        if (colonMatch[1]) sig = uifCodeToPolicy(colonMatch[1]);
        if (colonMatch[2]) dec = uifCodeToPolicy(colonMatch[2]);
        if (colonMatch[3]) aut = uifCodeToPolicy(colonMatch[3]);
      }
    }
  }

  return {
    dec,
    sig,
    aut,
    detected: dec !== 'unknown' || sig !== 'unknown' || aut !== 'unknown',
  };
}

/**
 * Lightweight probe for the connected YubiKey's OpenPGP touch policies.
 * Prefers `gpg-connect-agent "SCD GETATTR UIF" /bye` so it works reliably even
 * when `scdaemon` holds an exclusive PC/SC smartcard lock that blocks `ykman`.
 */
export async function probeYubiKeyTouchPolicies(
  deps: Pick<SecurityPostureDeps, 'execCommand' | 'refreshPath'> = {}
): Promise<YubiKeyTouchPolicies> {
  const execFn = deps.execCommand || defaultExec;
  const refreshPathFn =
    deps.refreshPath ?? (!deps.execCommand ? () => refreshProcessPath() : undefined);
  if (refreshPathFn) {
    await refreshPathFn().catch(() => {});
  }

  try {
    const { stdout } = await execFn(
      'gpg-connect-agent',
      ['SCD GETATTR UIF', '/bye'],
      CLI_TIMEOUT_MS
    );
    const uif = parseGpgCardUif(stdout);
    if (uif.detected) {
      return {
        dec: uif.dec,
        sig: uif.sig,
        aut: uif.aut,
        detected: true,
        ykmanAvailable: true,
      };
    }
  } catch {
    // Fall back to ykman below
  }

  try {
    const { stdout } = await execFn('ykman', ['openpgp', 'info'], CLI_TIMEOUT_MS);
    const policies = parseYkmanOpenPgpInfo(stdout);
    return {
      ...policies,
      detected: true,
      ykmanAvailable: true,
    };
  } catch (err: any) {
    const code = err?.code;
    const message = String(err?.stderr || err?.message || '').trim();
    const isMissing = code === 'ENOENT' || message.includes('ENOENT');
    return {
      dec: 'unknown',
      sig: 'unknown',
      aut: 'unknown',
      detected: false,
      ykmanAvailable: !isMissing,
      ...(isMissing ? {} : { detail: message || undefined }),
    };
  }
}

/**
 * Executes read-only CLI probes and filesystem checks to audit YubiKey & GPG security posture.
 */
export async function runSecurityPostureAudit(
  config: AppConfig,
  deps: SecurityPostureDeps = {}
): Promise<SecurityPostureReport> {
  const execFn = deps.execCommand || defaultExec;
  const readFileFn = deps.readFile || ((filePath: string) => fs.readFileSync(filePath, 'utf-8'));
  const existsFn = deps.existsSync || fs.existsSync;
  const listMountsFn = deps.listMounts || defaultListMounts;
  const getPinentryStatusFn = deps.getPinentryStatus || ((cfg: AppConfig) => defaultGetPinentryStatus(cfg));
  const nowFn = deps.now || (() => new Date().toISOString());
  const refreshPathFn =
    deps.refreshPath ?? (!deps.execCommand ? () => refreshProcessPath() : undefined);

  if (refreshPathFn) {
    await refreshPathFn().catch(() => {});
  }

  // Run independent read-only probes concurrently
  const [ykmanResult, pinentryStatus, mountsResult, gpgAlgoResult, ageVaults, yubikeyAgeSlots] = await Promise.all([
    (async (): Promise<YubiKeyTouchPolicies> => {
      let baseResult: YubiKeyTouchPolicies;
      try {
        const { stdout } = await execFn('ykman', ['openpgp', 'info'], CLI_TIMEOUT_MS);
        const policies = parseYkmanOpenPgpInfo(stdout);
        baseResult = {
          ...policies,
          detected: true,
          ykmanAvailable: true,
        };
      } catch (err: any) {
        const code = err?.code;
        const message = String(err?.stderr || err?.message || '').trim();
        const isMissing = code === 'ENOENT' || message.includes('ENOENT');
        baseResult = {
          dec: 'unknown',
          sig: 'unknown',
          aut: 'unknown',
          detected: false,
          ykmanAvailable: !isMissing,
          ...(isMissing ? {} : { detail: message || undefined }),
        };
      }

      // If ykman was blocked by scdaemon's exclusive PC/SC lock (or unavailable), read UIF via scdaemon.
      if (!baseResult.detected || baseResult.dec === 'unknown') {
        try {
          const { stdout } = await execFn(
            'gpg-connect-agent',
            ['SCD GETATTR UIF', '/bye'],
            CLI_TIMEOUT_MS
          );
          const uif = parseGpgCardUif(stdout);
          if (uif.detected) {
            return {
              ...baseResult,
              dec: uif.dec !== 'unknown' ? uif.dec : baseResult.dec,
              sig: uif.sig !== 'unknown' ? uif.sig : baseResult.sig,
              aut: uif.aut !== 'unknown' ? uif.aut : baseResult.aut,
              detected: true,
            };
          }
        } catch {
          // Keep original ykman result
        }
      }

      return baseResult;
    })(),
    getPinentryStatusFn(config).catch(() => null),
    listMountsFn().catch(() => [] as MountInfo[]),
    (async (): Promise<GpgAlgorithmInfo> => {
      try {
        const { stdout } = await execFn(
          'gpg',
          ['--list-secret-keys', '--with-colons'],
          CLI_TIMEOUT_MS
        );
        return parseGpgAlgorithms(stdout);
      } catch {
        return {
          available: false,
          algorithms: [],
          hasClassicalOnly: false,
          hasPostQuantum: false,
          keyCount: 0,
        };
      }
    })(),
    deps.getAgeVaults ? deps.getAgeVaults().catch(() => [] as AgeVaultPostureSummary[]) : Promise.resolve([] as AgeVaultPostureSummary[]),
    deps.getYubiKeyAgeSlots ? deps.getYubiKeyAgeSlots().catch(() => [] as YubiKeyAgeSlotInfo[]) : Promise.resolve([] as YubiKeyAgeSlotInfo[]),
  ]);

  let gpgAgentContent = '';
  if (pinentryStatus?.homedir) {
    const confPath = path.join(pinentryStatus.homedir, 'gpg-agent.conf');
    try {
      if (existsFn(confPath)) {
        gpgAgentContent = readFileFn(confPath);
      }
    } catch {
      gpgAgentContent = '';
    }
  }
  const gpgAgent = parseGpgAgentConf(gpgAgentContent);

  const rootMount = mountsResult.find((m) => m.isRoot) || mountsResult[0];
  const fallbackStoreDir = path.join(
    process.env.HOME || process.env.USERPROFILE || '',
    '.password-store'
  );
  const storeDir = rootMount?.path || fallbackStoreDir;
  const recipientCount = countStoreRecipients(storeDir, {
    existsSync: existsFn,
    readFile: readFileFn,
  });

  return evaluateSecurityPosture({
    yubikey: ykmanResult,
    gpgAgent,
    recipientCount,
    algorithms: gpgAlgoResult,
    pinentryStatus,
    ageVaults,
    yubikeyAgeSlots,
    checkedAt: nowFn(),
  });
}
