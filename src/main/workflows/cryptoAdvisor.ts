import { isolateUntrustedInput, sanitizeAiOutputText } from '../core/ai/promptIsolation';
import type { AiOrchestrator } from '../core/ai/orchestrator';
import { detectTier0Markers } from '../core/ai/scrubber';
import { AiSecurityError, type AiSecurityErrorCode } from '../core/ai/types';
import type { CryptoHealthReport, VcsStatus } from '../core/types';
import type { SecurityPostureReport } from '../securityPosture';

export const CRYPTO_ADVISOR_SCHEMA_ID = 'void.workflow.crypto-advisor.v1';

export type CryptoAdvisorActionKind =
  | 'open-migration-wizard'
  | 'open-identity-manager'
  | 'refresh-posture'
  | 'run-rotation-coach';

export interface CryptoAdvisorAction {
  id: string;
  label: string;
  kind: CryptoAdvisorActionKind;
  description: string;
  primary?: boolean;
}

export interface CryptoAdvisorFinding {
  id: string;
  severity: 'pass' | 'warn' | 'risk' | 'info';
  title: string;
  detail: string;
}

export interface SanitizedCryptoAdvisorContext {
  cryptoHealth: {
    provider: string;
    available: boolean;
    version?: string;
    supportsPQ: boolean;
    checks: Array<{
      id: string;
      severity: 'pass' | 'warn' | 'risk' | 'info';
      message: string;
      remediation?: string;
    }>;
  } | null;
  posture: {
    overallStatus: 'pass' | 'warn' | 'risk';
    checkedAt: string;
    pinentryActive: boolean;
    recipientCount: number | null;
    algorithms: {
      available: boolean;
      algorithms: string[];
      hasClassicalOnly: boolean;
      hasPostQuantum: boolean;
      keyCount: number;
    };
    yubikey: {
      detected: boolean;
      ykmanAvailable: boolean;
      dec: string;
      sig: string;
      aut: string;
    };
    gpgAgent: {
      defaultCacheTtl: number;
      maxCacheTtl: number;
    };
    checks: Array<{
      id: string;
      title: string;
      severity: 'pass' | 'warn' | 'risk' | 'info';
      statusLabel: string;
      summary: string;
    }>;
  } | null;
  vcsStatus: {
    kind: string;
    branch?: string;
    clean: boolean;
    ahead?: number;
    behind?: number;
    hasConflicts: boolean;
    modifiedFileCount: number;
  } | null;
}

export interface CryptoAdvisorInput {
  question: string;
  cryptoHealth: CryptoHealthReport | null;
  vcsStatus: VcsStatus | null;
  postureReport?: SecurityPostureReport | null;
}

export interface CryptoAdvisorRequest {
  question: string;
  vaultId?: string;
  useAi?: boolean;
  allowCloud?: boolean;
}

export type CryptoAdvisorAiStatus =
  | 'disabled'
  | 'used'
  | 'cloud_confirmation_required'
  | 'unavailable'
  | 'error';

export interface CryptoAdvisorResponse {
  question: string;
  answer: string;
  source: 'deterministic' | 'ai';
  aiStatus: CryptoAdvisorAiStatus;
  aiErrorCode?: AiSecurityErrorCode | 'CLOUD_CONFIRMATION_REQUIRED';
  findings: CryptoAdvisorFinding[];
  actions: CryptoAdvisorAction[];
  /** Hard invariant: advisor strictly inspects structured health/VCS status — zero private keys. */
  privateKeysAccessed: false;
  generatedAt: number;
}

export interface CryptoAdvisorOptions {
  aiOrchestrator?: AiOrchestrator;
  useAi?: boolean;
  allowCloud?: boolean;
  now?: number;
  signal?: AbortSignal;
}

interface AiAdvisorRawResponse {
  answer?: unknown;
}

/**
 * Strictly allow-lists non-secret fields from CryptoHealthReport, SecurityPostureReport,
 * and VcsStatus. Zero private keys, raw file contents, repo paths, or secret payloads.
 */
export function sanitizeCryptoAdvisorContext(
  cryptoHealth: CryptoHealthReport | null,
  vcsStatus: VcsStatus | null,
  postureReport?: SecurityPostureReport | null
): SanitizedCryptoAdvisorContext {
  const safeCryptoHealth = cryptoHealth
    ? {
        provider: String(cryptoHealth.provider),
        available: Boolean(cryptoHealth.available),
        ...(cryptoHealth.version ? { version: String(cryptoHealth.version) } : {}),
        supportsPQ: Boolean(cryptoHealth.supportsPQ),
        checks: Array.isArray(cryptoHealth.checks)
          ? cryptoHealth.checks.map((c) => ({
              id: String(c.id),
              severity: c.severity,
              message: String(c.message),
              ...(c.remediation ? { remediation: String(c.remediation) } : {}),
            }))
          : [],
      }
    : null;

  const safePosture = postureReport
    ? {
        overallStatus: postureReport.overallStatus,
        checkedAt: String(postureReport.checkedAt),
        pinentryActive: Boolean(postureReport.pinentryActive),
        recipientCount:
          typeof postureReport.recipientCount === 'number' ? postureReport.recipientCount : null,
        algorithms: {
          available: Boolean(postureReport.algorithms?.available),
          algorithms: Array.isArray(postureReport.algorithms?.algorithms)
            ? postureReport.algorithms.algorithms.map(String)
            : [],
          hasClassicalOnly: Boolean(postureReport.algorithms?.hasClassicalOnly),
          hasPostQuantum: Boolean(postureReport.algorithms?.hasPostQuantum),
          keyCount: Number(postureReport.algorithms?.keyCount ?? 0),
        },
        yubikey: {
          detected: Boolean(postureReport.yubikey?.detected),
          ykmanAvailable: Boolean(postureReport.yubikey?.ykmanAvailable),
          dec: String(postureReport.yubikey?.dec ?? 'unknown'),
          sig: String(postureReport.yubikey?.sig ?? 'unknown'),
          aut: String(postureReport.yubikey?.aut ?? 'unknown'),
        },
        gpgAgent: {
          defaultCacheTtl: Number(postureReport.gpgAgent?.defaultCacheTtl ?? 0),
          maxCacheTtl: Number(postureReport.gpgAgent?.maxCacheTtl ?? 0),
        },
        checks: Array.isArray(postureReport.checks)
          ? postureReport.checks.map((c) => ({
              id: String(c.id),
              title: String(c.title),
              severity: c.severity,
              statusLabel: String(c.statusLabel),
              summary: String(c.summary),
            }))
          : [],
      }
    : null;

  const safeVcsStatus = vcsStatus
    ? {
        kind: String(vcsStatus.kind),
        ...(vcsStatus.branch ? { branch: String(vcsStatus.branch) } : {}),
        clean: Boolean(vcsStatus.clean),
        ...(typeof vcsStatus.ahead === 'number' ? { ahead: vcsStatus.ahead } : {}),
        ...(typeof vcsStatus.behind === 'number' ? { behind: vcsStatus.behind } : {}),
        hasConflicts: Boolean(vcsStatus.hasConflicts),
        modifiedFileCount: Array.isArray(vcsStatus.modifiedFiles)
          ? vcsStatus.modifiedFiles.length
          : 0,
      }
    : null;

  const ctx: SanitizedCryptoAdvisorContext = {
    cryptoHealth: safeCryptoHealth,
    posture: safePosture,
    vcsStatus: safeVcsStatus,
  };

  const markers = detectTier0Markers(JSON.stringify(ctx));
  if (markers.length > 0) {
    throw new AiSecurityError(
      'TIER_0_FORBIDDEN',
      `Blocked advisor context containing Tier-0 material markers: ${markers.join(', ')}.`
    );
  }

  return ctx;
}

function collectFindingsAndActions(ctx: SanitizedCryptoAdvisorContext): {
  findings: CryptoAdvisorFinding[];
  actions: CryptoAdvisorAction[];
} {
  const findings: CryptoAdvisorFinding[] = [];
  const actions: CryptoAdvisorAction[] = [];
  let needsPqMigration = false;
  let needsRecipientBackup = false;

  if (ctx.cryptoHealth) {
    if (!ctx.cryptoHealth.supportsPQ) {
      needsPqMigration = true;
      findings.push({
        id: 'crypto-no-pq',
        severity: 'warn',
        title: `Provider "${ctx.cryptoHealth.provider}" lacks post-quantum support`,
        detail:
          'Classical RSA/ECC vaults remain vulnerable to future Harvest-Now-Decrypt-Later attacks.',
      });
    } else {
      findings.push({
        id: 'crypto-pq-ready',
        severity: 'pass',
        title: `Provider "${ctx.cryptoHealth.provider}" supports post-quantum cryptography`,
        detail: ctx.cryptoHealth.version
          ? `Detected version ${ctx.cryptoHealth.version}.`
          : 'Hybrid PQ encryption is available.',
      });
    }

    for (const check of ctx.cryptoHealth.checks) {
      if (check.severity === 'risk' || check.severity === 'warn') {
        findings.push({
          id: `health-${check.id}`,
          severity: check.severity,
          title: check.id,
          detail: check.message,
        });
      }
    }
  }

  if (ctx.posture) {
    if (ctx.posture.algorithms.hasClassicalOnly && !ctx.posture.algorithms.hasPostQuantum) {
      needsPqMigration = true;
      findings.push({
        id: 'posture-classical-only',
        severity: 'warn',
        title: 'Classical-only key algorithms detected',
        detail: `Algorithms: ${ctx.posture.algorithms.algorithms.join(', ') || 'classical'}. Upgrade to Age PQ (ML-KEM-768 hybrid).`,
      });
    }

    if (ctx.posture.recipientCount !== null && ctx.posture.recipientCount <= 1) {
      needsRecipientBackup = true;
      findings.push({
        id: 'posture-single-recipient',
        severity: 'warn',
        title: 'Single recipient vault',
        detail: 'Add an offline recovery key so losing one key or YubiKey cannot lock you out.',
      });
    }

    if (ctx.posture.yubikey.detected && ctx.posture.yubikey.dec === 'off') {
      findings.push({
        id: 'posture-yubikey-touch-off',
        severity: 'risk',
        title: 'YubiKey decrypt touch policy is OFF',
        detail: 'Enable physical touch confirmation to prevent silent decryption.',
      });
    }

    if (!ctx.posture.pinentryActive) {
      findings.push({
        id: 'posture-pinentry-inactive',
        severity: 'warn',
        title: 'pinentry-void is inactive',
        detail: 'Enable pinentry-void for unified, secure passphrase prompts.',
      });
    }
  }

  if (ctx.vcsStatus) {
    if (ctx.vcsStatus.hasConflicts) {
      findings.push({
        id: 'vcs-conflicts',
        severity: 'risk',
        title: `${ctx.vcsStatus.kind.toUpperCase()} sync conflicts detected`,
        detail: 'Resolve repository conflicts before rotating keys or migrating to PQ.',
      });
    } else if (!ctx.vcsStatus.clean) {
      findings.push({
        id: 'vcs-dirty',
        severity: 'warn',
        title: `${ctx.vcsStatus.modifiedFileCount} uncommitted change(s) in ${ctx.vcsStatus.kind.toUpperCase()}`,
        detail: 'Commit and sync local changes before starting a cryptographic migration.',
      });
    } else {
      findings.push({
        id: 'vcs-clean',
        severity: 'pass',
        title: `${ctx.vcsStatus.kind.toUpperCase()} working copy is clean`,
        detail: ctx.vcsStatus.branch
          ? `On branch "${ctx.vcsStatus.branch}".`
          : 'Ready for safe migration.',
      });
    }
  }

  if (needsPqMigration) {
    actions.push({
      id: 'launch-pq-migration',
      label: 'Launch PQ Migration Wizard',
      kind: 'open-migration-wizard',
      description: 'Non-destructively migrate to Void Native (Age PQ ML-KEM-768 hybrid) with parity verification.',
      primary: true,
    });
  } else {
    actions.push({
      id: 'launch-pq-migration',
      label: 'Open Migration Wizard',
      kind: 'open-migration-wizard',
      description: 'Review or create a post-quantum vault with offline recovery keys.',
    });
  }

  if (needsRecipientBackup) {
    actions.push({
      id: 'open-identity-manager',
      label: 'Add Recovery Key',
      kind: 'open-identity-manager',
      description: 'Manage recipients and add an offline backup or secondary hardware key.',
    });
  }

  actions.push({
    id: 'refresh-posture',
    label: 'Re-run Posture Audit',
    kind: 'refresh-posture',
    description: 'Refresh live YubiKey, GPG agent, and algorithm posture checks.',
  });

  return { findings, actions };
}

function buildDeterministicAnswer(
  question: string,
  ctx: SanitizedCryptoAdvisorContext,
  findings: readonly CryptoAdvisorFinding[]
): string {
  const lower = question.toLowerCase();
  const lines: string[] = [];

  if (/\b(pq|post[- ]?quantum|quantum|hndl|harvest|ml-?kem|upgrade|migrat|age)\b/i.test(lower)) {
    const pqReady =
      Boolean(ctx.cryptoHealth?.supportsPQ) ||
      Boolean(ctx.posture?.algorithms.hasPostQuantum && !ctx.posture.algorithms.hasClassicalOnly);
    if (pqReady) {
      lines.push(
        'Your current crypto configuration reports hybrid post-quantum readiness. Keep an offline recovery key configured and sync regularly.'
      );
    } else {
      lines.push(
        'Your vault is currently using classical-only encryption (vulnerable to Harvest-Now-Decrypt-Later attacks). Use the Migration Wizard below to non-destructively copy entries into a Void Native Age PQ (ML-KEM-768 hybrid) vault while leaving your current vault intact.'
      );
    }
    if (ctx.vcsStatus && (!ctx.vcsStatus.clean || ctx.vcsStatus.hasConflicts)) {
      lines.push(
        `Before migrating, resolve your ${ctx.vcsStatus.kind.toUpperCase()} status (${ctx.vcsStatus.hasConflicts ? 'conflicts detected' : `${ctx.vcsStatus.modifiedFileCount} uncommitted file(s)`}).`
      );
    }
  } else if (/\b(vcs|git|jj|sync|conflict|commit|dirty|branch)\b/i.test(lower)) {
    if (!ctx.vcsStatus) {
      lines.push('No VCS status report is available yet.');
    } else if (ctx.vcsStatus.hasConflicts) {
      lines.push(
        `Your ${ctx.vcsStatus.kind.toUpperCase()} repository currently has conflicts. Resolve them before rotating recipients or migrating encryption.`
      );
    } else if (!ctx.vcsStatus.clean) {
      lines.push(
        `Your ${ctx.vcsStatus.kind.toUpperCase()} working copy has ${ctx.vcsStatus.modifiedFileCount} modified file(s). Commit or sync them before running a migration.`
      );
    } else {
      lines.push(
        `Your ${ctx.vcsStatus.kind.toUpperCase()} working copy is clean${ctx.vcsStatus.branch ? ` on branch "${ctx.vcsStatus.branch}"` : ''} and safe for a non-destructive PQ migration.`
      );
    }
  } else if (/\b(yubikey|touch|uif|pin|hardware)\b/i.test(lower)) {
    if (!ctx.posture?.yubikey.ykmanAvailable) {
      lines.push('ykman is not detected, so Void cannot inspect hardware touch policies right now.');
    } else if (!ctx.posture.yubikey.detected) {
      lines.push('No YubiKey was detected during the last posture check.');
    } else if (ctx.posture.yubikey.dec === 'off') {
      lines.push(
        'Your YubiKey decrypt touch policy is OFF. Require physical touch ("on" or "fixed") to prevent silent decryption.'
      );
    } else {
      lines.push(`YubiKey decrypt touch policy is currently "${ctx.posture.yubikey.dec}".`);
    }
  } else {
    const risks = findings.filter((f) => f.severity === 'risk');
    const warns = findings.filter((f) => f.severity === 'warn');
    if (risks.length === 0 && warns.length === 0) {
      lines.push('All inspected crypto health and VCS checks look good with no active risks or warnings.');
    } else {
      lines.push(
        `Found ${risks.length} risk(s) and ${warns.length} warning(s) across your structured crypto health and VCS reports.`
      );
      for (const f of [...risks, ...warns].slice(0, 4)) {
        lines.push(`• ${f.title}: ${f.detail}`);
      }
    }
  }

  return lines.join('\n');
}

function buildAdvisorSystemPrompt(): string {
  return [
    'You are Void Crypto & Post-Quantum Migration Advisor.',
    'Answer ONLY from the provided structured CryptoHealthReport, SecurityPostureReport, and VcsStatus JSON.',
    'You have zero access to private keys, passwords, or secret payloads. Never ask users to paste private keys or passphrases.',
    'Respond concisely as JSON: {"answer":"plain English answer referencing only the provided report facts"}.',
  ].join('\n');
}

/**
 * Answers user cryptography and PQ migration questions strictly against structured
 * CryptoHealthReport, optional SecurityPostureReport, and VcsStatus (zero private keys).
 * Returns click-to-run remediation actions including launching MigrationWizardModal.
 */
export async function askCryptoAdvisor(
  input: CryptoAdvisorInput,
  options: CryptoAdvisorOptions = {}
): Promise<CryptoAdvisorResponse> {
  const generatedAt = options.now ?? Date.now();
  const question = (input.question ?? '').trim();
  if (!question) {
    throw new Error('Question must not be empty.');
  }

  // Block any accidental private key or secret material pasted into the user question.
  const questionMarkers = detectTier0Markers(question);
  if (questionMarkers.length > 0) {
    throw new AiSecurityError(
      'TIER_0_FORBIDDEN',
      `Refused question containing Tier-0 secret markers (${questionMarkers.join(', ')}). Never paste private keys or secrets into the advisor.`
    );
  }

  const sanitizedContext = sanitizeCryptoAdvisorContext(
    input.cryptoHealth,
    input.vcsStatus,
    input.postureReport
  );
  const { findings, actions } = collectFindingsAndActions(sanitizedContext);

  let answer = buildDeterministicAnswer(question, sanitizedContext, findings);
  let source: 'deterministic' | 'ai' = 'deterministic';
  let aiStatus: CryptoAdvisorAiStatus = 'disabled';
  let aiErrorCode: CryptoAdvisorResponse['aiErrorCode'];

  if (options.useAi && options.aiOrchestrator) {
    try {
      const payload = JSON.stringify({
        question,
        report: sanitizedContext,
      });
      const isolated = isolateUntrustedInput('crypto_advisor_request', payload);
      const raw = await options.aiOrchestrator.completeStructured<AiAdvisorRawResponse>(
        `${buildAdvisorSystemPrompt()}\n${isolated.systemGuard}`,
        isolated.wrappedPayload,
        CRYPTO_ADVISOR_SCHEMA_ID,
        {
          tier: 2,
          capability: 'doc_qa',
          allowCloud: Boolean(options.allowCloud),
          signal: options.signal,
        }
      );
      if (raw && typeof raw.answer === 'string' && raw.answer.trim()) {
        answer = sanitizeAiOutputText(raw.answer.trim());
        source = 'ai';
        aiStatus = 'used';
      } else {
        aiStatus = 'error';
      }
    } catch (err: unknown) {
      if (err instanceof AiSecurityError) {
        if (err.code === 'CLOUD_CAPABILITY_UNCONFIRMED') {
          aiStatus = 'cloud_confirmation_required';
          aiErrorCode = 'CLOUD_CONFIRMATION_REQUIRED';
        } else if (err.code === 'PROVIDER_UNAVAILABLE') {
          aiStatus = 'unavailable';
          aiErrorCode = err.code;
        } else {
          aiStatus = 'error';
          aiErrorCode = err.code;
        }
      } else {
        aiStatus = 'error';
      }
    }
  }

  return {
    question,
    answer,
    source,
    aiStatus,
    ...(aiErrorCode ? { aiErrorCode } : {}),
    findings,
    actions,
    privateKeysAccessed: false,
    generatedAt,
  };
}
