import * as fsPromises from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditLog, verifyAuditChain } from '../gatekeeper/auditLog';
import {
  FIREWALL_ALLOWLIST_FILENAME,
  FirewallAllowlistStore,
} from './allowlistStore';
import { FirewallInterceptController } from './interceptController';
import { PasteGuard } from './pasteGuard';
import type { PasteGuardEvaluation } from './types';

describe('FirewallInterceptController', () => {
  let tmpDir: string;
  let auditFilePath: string;
  let allowlistFilePath: string;
  let auditLog: AuditLog;
  let allowlistStore: FirewallAllowlistStore;

  const rawSecret = 'ProdSecretValue!2026#NeverLeak';
  const rawPayload = `API_KEY=${rawSecret} user=alice`;

  beforeEach(async () => {
    tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'void-fw-intercept-'));
    auditFilePath = path.join(tmpDir, 'audit-log.jsonl');
    allowlistFilePath = path.join(tmpDir, FIREWALL_ALLOWLIST_FILENAME);
    auditLog = new AuditLog({ filePath: auditFilePath });
    allowlistStore = new FirewallAllowlistStore({ filePath: allowlistFilePath });
  });

  afterEach(async () => {
    await fsPromises.rm(tmpDir, { recursive: true, force: true });
  });

  async function createVaultEvaluation(): Promise<PasteGuardEvaluation> {
    const guard = new PasteGuard();
    guard.rebuildVaultIndex([{ handle: 'void://work/prod-api', value: rawSecret }]);
    return guard.evaluateClipboardPayload(rawPayload, {
      targetApp: 'Chrome',
      targetOrigin: 'https://chatgpt.com/chat?debug=secret-query',
    });
  }

  it('exposes strictly sanitized view with zero raw secret plaintext or suggestedReplacement', async () => {
    const onChanged = vi.fn();
    const controller = new FirewallInterceptController({
      allowlistStore,
      auditLog,
      onChanged,
    });
    const evaluation = await createVaultEvaluation();
    const view = controller.beginIntercept(evaluation, {
      writeClipboard: vi.fn(),
    });

    expect(view.sessionId).toBeTruthy();
    expect(view.canSwapHandle).toBe(true);
    expect(view.decision.matchedHandles).toEqual(['void://work/prod-api']);
    expect(view.decision.detectedTypes).toContain('vault_secret');
    expect(view.decision.targetApp).toBe('Chrome');
    expect(view.decision.targetOrigin).toBe('https://chatgpt.com');
    expect(view.decision.suggestedReplacement).toBeUndefined();

    const serialized = JSON.stringify(view);
    expect(serialized).not.toContain(rawSecret);
    expect(serialized).not.toContain('user=alice');
    expect(serialized).not.toContain('secret-query');
    expect(onChanged).toHaveBeenCalledWith(view);
  });

  it('handles redact, swap_handle, allow_once, trust_destination, and cancel with valid audit chain', async () => {
    const controller = new FirewallInterceptController({ allowlistStore, auditLog });

    // 1. redact
    const writeRedact = vi.fn();
    const eval1 = await createVaultEvaluation();
    const v1 = controller.beginIntercept(eval1, { writeClipboard: writeRedact });
    const r1 = await controller.resolveIntercept(v1.sessionId, 'redact');
    expect(r1).toMatchObject({ ok: true, action: 'redact', decision: 'redacted' });
    expect(writeRedact).toHaveBeenCalledWith('API_KEY={{VOID_REDACTED_1}} user=alice');
    expect(controller.getActiveIntercept()).toBeNull();

    // 2. swap_handle
    const writeSwap = vi.fn();
    const eval2 = await createVaultEvaluation();
    const v2 = controller.beginIntercept(eval2, { writeClipboard: writeSwap });
    const r2 = await controller.resolveIntercept(v2.sessionId, 'swap_handle');
    expect(r2).toMatchObject({ ok: true, action: 'swap_handle', decision: 'swapped' });
    expect(writeSwap).toHaveBeenCalledWith('API_KEY=void://work/prod-api user=alice');
    expect(controller.getActiveIntercept()).toBeNull();

    // 3. allow_once (must NOT persist allowlist rule)
    const allowOnceCb = vi.fn();
    const eval3 = await createVaultEvaluation();
    const v3 = controller.beginIntercept(eval3, { writeClipboard: vi.fn(), onAllow: allowOnceCb });
    const r3 = await controller.resolveIntercept(v3.sessionId, 'allow_once');
    expect(r3).toMatchObject({ ok: true, action: 'allow_once', decision: 'allowed_once' });
    expect(allowOnceCb).toHaveBeenCalledTimes(1);
    expect(await allowlistStore.list()).toHaveLength(0);

    // 4. trust_destination (persists scoped allowlist rule)
    const trustCb = vi.fn();
    const eval4 = await createVaultEvaluation();
    const v4 = controller.beginIntercept(eval4, { writeClipboard: vi.fn(), onAllow: trustCb });
    const r4 = await controller.resolveIntercept(v4.sessionId, 'trust_destination');
    expect(r4).toMatchObject({ ok: true, action: 'trust_destination', decision: 'allowlisted' });
    expect(trustCb).toHaveBeenCalledTimes(1);
    expect(
      await allowlistStore.isAllowlisted('void://work/prod-api', 'chrome', 'https://chatgpt.com')
    ).toBe(true);
    expect(
      await allowlistStore.isAllowlisted('void://work/other', 'chrome', 'https://chatgpt.com')
    ).toBe(false);

    // 5. cancel (must NOT write clipboard or append allowlist)
    const cancelWrite = vi.fn();
    const cancelCb = vi.fn();
    const eval5 = await createVaultEvaluation();
    const v5 = controller.beginIntercept(eval5, { writeClipboard: cancelWrite, onCancel: cancelCb });
    const r5 = await controller.resolveIntercept(v5.sessionId, 'cancel');
    expect(r5).toMatchObject({ ok: true, action: 'cancel', decision: 'cancelled' });
    expect(cancelWrite).not.toHaveBeenCalled();
    expect(cancelCb).toHaveBeenCalledTimes(1);
    expect(controller.getActiveIntercept()).toBeNull();

    // Verify audit log content & zero raw plaintext leakage
    const entries = await auditLog.query();
    expect(entries).toHaveLength(4);
    expect(entries.map((e) => e.eventType)).toEqual([
      'firewall_intercept',
      'firewall_intercept',
      'firewall_intercept',
      'firewall_intercept',
    ]);
    expect(entries.map((e) => e.decision)).toEqual([
      'redacted',
      'swapped',
      'allowed_once',
      'allowlisted',
    ]);

    const rawAuditJsonl = await fsPromises.readFile(auditFilePath, 'utf8');
    expect(rawAuditJsonl).not.toContain(rawSecret);
    expect(rawAuditJsonl).not.toContain('user=alice');

    // Verify cryptographic hash-chain integrity
    const verifyRes = await auditLog.verify();
    expect(verifyRes.valid).toBe(true);
    expect(verifyRes.totalEntries).toBe(4);
    const standaloneVerify = await verifyAuditChain(auditFilePath);
    expect(standaloneVerify.valid).toBe(true);
  });

  it('fails cleanly when swap_handle is requested without a matching vault handle', async () => {
    const controller = new FirewallInterceptController({ allowlistStore, auditLog });
    const writeClipboard = vi.fn();
    const fakeToken = 'ghp_1234567890abcdefghijklmnopqrstuv';
    const guard = new PasteGuard();
    const patternEval = await guard.evaluateClipboardPayload(`token=${fakeToken}`, {
      targetApp: 'Slack',
    });

    const view = controller.beginIntercept(patternEval, { writeClipboard });
    expect(view.canSwapHandle).toBe(false);

    const swapRes = await controller.resolveIntercept(view.sessionId, 'swap_handle');
    expect(swapRes.ok).toBe(false);
    expect(swapRes.error).toMatch(/handle/i);
    expect(writeClipboard).not.toHaveBeenCalled();
    expect(await auditLog.query()).toHaveLength(0);

    // Session stays active so user can still redact safely
    expect(controller.getActiveIntercept()?.sessionId).toBe(view.sessionId);
    const redactRes = await controller.resolveIntercept(view.sessionId, 'redact');
    expect(redactRes.ok).toBe(true);
    expect(writeClipboard).toHaveBeenCalledWith('token={{VOID_REDACTED_1}}');

    const rawAudit = await fsPromises.readFile(auditFilePath, 'utf8');
    expect(rawAudit).not.toContain(fakeToken);
  });

  it('wipes all active sessions immediately on clear() (lock/suspend/quit)', async () => {
    const onChanged = vi.fn();
    const controller = new FirewallInterceptController({ allowlistStore, auditLog, onChanged });
    const eval1 = await createVaultEvaluation();
    const writeClipboard = vi.fn();
    const view = controller.beginIntercept(eval1, { writeClipboard });

    expect(controller.getActiveIntercept()?.sessionId).toBe(view.sessionId);
    controller.clear();
    expect(controller.getActiveIntercept()).toBeNull();
    expect(onChanged).toHaveBeenLastCalledWith(null);

    const afterClear = await controller.resolveIntercept(view.sessionId, 'redact');
    expect(afterClear.ok).toBe(false);
    expect(writeClipboard).not.toHaveBeenCalled();
  });
});
