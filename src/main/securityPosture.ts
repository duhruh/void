import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type { AppConfig } from './config';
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
  detail?: string;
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
 * Parses `ykman openpgp info` stdout to extract Decrypt, Sign, and Authenticate touch policies.
 */
export function parseYkmanOpenPgpInfo(stdout: string): {
  dec: YubiKeyTouchPolicy;
  sig: YubiKeyTouchPolicy;
  aut: YubiKeyTouchPolicy;
} {
  const result: {
    dec: YubiKeyTouchPolicy;
    sig: YubiKeyTouchPolicy;
    aut: YubiKeyTouchPolicy;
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

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      if (inTouchSection && seenPolicyLine) {
        inTouchSection = false;
      }
      continue;
    }

    if (/^touch\s+polic(?:y|ies)\s*:/i.test(trimmed)) {
      inTouchSection = true;
      seenPolicyLine = false;
      continue;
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
  const { yubikey, gpgAgent, recipientCount, algorithms, pinentryStatus } = inputs;
  const checks: PostureCheckItem[] = [];

  // 1. YubiKey OpenPGP Touch Policy
  if (!yubikey.ykmanAvailable) {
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
    } else {
      checks.push({
        id: 'yubikey-touch',
        title: 'YubiKey Touch Policy (UIF)',
        severity: 'info',
        statusLabel: 'Unknown',
        summary: 'Could not determine OpenPGP decryption touch policy from ykman output.',
        detail,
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

  // 3. Vault Recipient Redundancy
  if (recipientCount === null) {
    checks.push({
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'info',
      statusLabel: 'Unknown',
      summary: 'Could not read .gpg-id from the root password store directory.',
    });
  } else if (recipientCount === 0) {
    checks.push({
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'warn',
      statusLabel: 'Warning',
      summary: 'No recipients were found in the root store .gpg-id file.',
      remediationCommand: 'gopass recipients add <key-id>',
      actions: [
        {
          id: 'open-identity-manager',
          label: 'Manage Keys & Recipients',
          kind: 'open-identity-manager',
          variant: 'outlined',
        },
      ],
    });
  } else if (recipientCount === 1) {
    checks.push({
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'risk',
      statusLabel: 'Risk',
      summary: 'Single-recipient vault detected (single point of failure). Losing this key permanently locks your vault.',
      detail: '1 recipient configured in root .gpg-id',
      remediationCommand: 'gopass recipients add <backup-key-id>',
      remediationHint: 'Add a backup hardware key or offline recovery key as a second recipient.',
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
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'pass',
      statusLabel: 'Pass',
      summary: `Multi-recipient vault configured with ${recipientCount} recipients for recovery redundancy.`,
      detail: `${recipientCount} recipients configured in root .gpg-id`,
    });
  }

  // 4. Algorithm / Post-Quantum Readiness
  if (!algorithms.available || algorithms.algorithms.length === 0) {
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
      statusLabel: 'Classical',
      summary: 'Using classical OpenPGP keys. Plan migration to hybrid post-quantum age (age1pq1...) for Harvest-Now-Decrypt-Later protection.',
      detail: `Detected: ${algorithms.algorithms.join(', ')} · Target: age1pq1... (ML-KEM-768 + X25519)`,
      actions: [
        {
          id: 'upgrade-age-pq',
          label: 'Upgrade to Age PQ',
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
  const [ykmanResult, pinentryStatus, mountsResult, gpgAlgoResult] = await Promise.all([
    (async (): Promise<YubiKeyTouchPolicies> => {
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
        if (isMissing) {
          return {
            dec: 'unknown',
            sig: 'unknown',
            aut: 'unknown',
            detected: false,
            ykmanAvailable: false,
          };
        }
        return {
          dec: 'unknown',
          sig: 'unknown',
          aut: 'unknown',
          detected: false,
          ykmanAvailable: true,
          detail: message || undefined,
        };
      }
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
    checkedAt: nowFn(),
  });
}
