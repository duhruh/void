import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import * as zlib from 'zlib';
import { PasteGuard } from './pasteGuard';
import { DropPreflightScanner, maskFindingPreview } from './dropPreflightScanner';

function buildUncompressedPdf(bodyText: string): Buffer {
  const content = `%PDF-1.4
1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj
2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj
3 0 obj
<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>
endobj
4 0 obj
<< /Length ${bodyText.length + 12} >>
stream
BT (${bodyText}) Tj ET
endstream
endobj
%%EOF`;
  return Buffer.from(content, 'ascii');
}

function buildFlatePdf(bodyText: string): Buffer {
  const rawStream = Buffer.from(`BT (${bodyText}) Tj ET`, 'ascii');
  const compressed = zlib.deflateSync(rawStream);
  const header = Buffer.from(
    `%PDF-1.4\n1 0 obj\n<< /Length ${compressed.length} /Filter /FlateDecode >>\nstream\n`,
    'ascii'
  );
  const footer = Buffer.from('\nendstream\nendobj\n%%EOF', 'ascii');
  return Buffer.concat([header, compressed, footer]);
}

describe('DropPreflightScanner', () => {
  beforeEach(() => {
    vi.useRealTimers();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('passes clean text notes without retaining volatile buffers', async () => {
    const guard = new PasteGuard();
    const scanner = new DropPreflightScanner({ pasteGuard: guard });

    const res = await scanner.scanPayload({ text: 'Meeting notes for Thursday at 2pm.' });

    expect(res.hasFindings).toBe(false);
    expect(res.findings).toEqual([]);
    expect(res.canRedactInPlace).toBe(true);
    expect(res.scannedBytes).toBeGreaterThan(0);
    expect(scanner.getActiveScanCount()).toBe(0);
  });

  it('detects unrelated vault secrets, API keys, private keys, and PII with zero raw plaintext leakage', async () => {
    const guard = new PasteGuard();
    const vaultSecret = 'ProdDatabaseRootPass!2026#XZ';
    const githubToken = 'ghp_abcdefghijklmnopqrstuvwxyz123456';
    const pemKey =
      '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAv1234567890\n-----END RSA PRIVATE KEY-----';
    const ssn = '123-45-6789';

    guard.rebuildVaultIndex([{ handle: 'void://work/prod-db', value: vaultSecret }]);
    const scanner = new DropPreflightScanner({ pasteGuard: guard });

    const note = [
      `db=${vaultSecret}`,
      `token=${githubToken}`,
      pemKey,
      `ssn=${ssn}`,
    ].join('\n');

    const res = await scanner.scanPayload({ text: note });

    expect(res.hasFindings).toBe(true);
    expect(res.canRedactInPlace).toBe(true);
    expect(scanner.getActiveScanCount()).toBe(1);

    const vaultFinding = res.findings.find((f) => f.source === 'vault-fingerprint');
    expect(vaultFinding).toBeDefined();
    expect(vaultFinding?.handle).toBe('void://work/prod-db');
    expect(vaultFinding?.maskedPreview).toBe('{{VOID_REDACTED}}');

    const ghFinding = res.findings.find((f) => f.type === 'github_token');
    expect(ghFinding).toBeDefined();
    expect(ghFinding?.maskedPreview).toBe('ghp_••••••');

    const pemFinding = res.findings.find((f) => f.type === 'pem_private_key');
    expect(pemFinding).toBeDefined();
    expect(pemFinding?.maskedPreview).toBe('-----BEGIN ••• PRIVATE KEY-----');

    const ssnFinding = res.findings.find((f) => f.type === 'us_ssn');
    expect(ssnFinding).toBeDefined();
    expect(ssnFinding?.maskedPreview).toBe('•••-••-••••');

    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain(vaultSecret);
    expect(serialized).not.toContain(githubToken);
    expect(serialized).not.toContain('MIIEowIBAAKCAQEAv1234567890');
    expect(serialized).not.toContain(ssn);
  });

  it('generates a redacted RAM-only copy without modifying original input and zeroizes the volatile buffer', async () => {
    const guard = new PasteGuard();
    const vaultSecret = 'VaultSecretAlpha!9988';
    const ghToken = 'ghp_9999999999abcdefghijklmnopqrstuv';
    guard.rebuildVaultIndex([{ handle: 'void://personal/alpha', value: vaultSecret }]);

    const scanner = new DropPreflightScanner({ pasteGuard: guard });
    const originalNote = `Keep this line.\nSecret: ${vaultSecret}\nToken: ${ghToken}\nEnd.`;

    const res = await scanner.scanPayload({ text: originalNote });
    expect(res.hasFindings).toBe(true);
    expect(scanner.getActiveScanCount()).toBe(1);

    const fillSpy = vi.spyOn(Buffer.prototype, 'fill');
    const redacted = scanner.applyRedaction(res.scanId);

    expect(redacted.redactedCount).toBe(2);
    expect(redacted.text).toBeDefined();
    expect(redacted.text).toContain('Keep this line.');
    expect(redacted.text).toContain('End.');
    expect(redacted.text).toContain('{{VOID_REDACTED_1}}');
    expect(redacted.text).toContain('{{VOID_REDACTED_2}}');
    expect(redacted.text).not.toContain(vaultSecret);
    expect(redacted.text).not.toContain(ghToken);

    // Original input string remains untouched
    expect(originalNote).toContain(vaultSecret);
    expect(originalNote).toContain(ghToken);

    // Volatile buffer zeroized & removed
    expect(fillSpy).toHaveBeenCalledWith(0);
    expect(scanner.getActiveScanCount()).toBe(0);
    expect(() => scanner.applyRedaction(res.scanId)).toThrow(/not found or expired/i);
  });

  it('scans uncompressed PDF buffers in RAM and redacts in place preserving byte length', async () => {
    const guard = new PasteGuard();
    const scanner = new DropPreflightScanner({ pasteGuard: guard });
    const ghToken = 'ghp_1234567890abcdefghijklmnopqrstuv';
    const pdfBuf = buildUncompressedPdf(`Release token: ${ghToken}`);

    const res = await scanner.scanPayload({
      bytesBase64: pdfBuf.toString('base64'),
      mimeType: 'application/pdf',
      fileName: 'report.pdf',
    });

    expect(res.hasFindings).toBe(true);
    expect(res.canRedactInPlace).toBe(true);
    expect(res.findings[0]?.type).toBe('github_token');
    expect(res.findings[0]?.maskedPreview).toBe('ghp_••••••');
    expect(JSON.stringify(res)).not.toContain(ghToken);

    const redacted = scanner.applyRedaction(res.scanId);
    expect(redacted.bytesBase64).toBeDefined();
    const redactedBuf = Buffer.from(redacted.bytesBase64!, 'base64');
    // Byte length preserved so PDF xref offsets remain valid
    expect(redactedBuf.byteLength).toBe(pdfBuf.byteLength);
    expect(redactedBuf.toString('latin1')).toContain('{{VOID_REDACTED}}');
    expect(redactedBuf.toString('latin1')).not.toContain(ghToken);
    // Original caller buffer untouched
    expect(pdfBuf.toString('latin1')).toContain(ghToken);
    expect(scanner.getActiveScanCount()).toBe(0);
  });

  it('detects secrets inside compressed FlateDecode PDF streams and flags non-in-place redaction', async () => {
    const guard = new PasteGuard();
    const scanner = new DropPreflightScanner({ pasteGuard: guard });
    const ghToken = 'ghp_compressedstreamtoken1234567890';
    const pdfBuf = buildFlatePdf(`Hidden: ${ghToken}`);

    const res = await scanner.scanPayload({
      bytesBase64: pdfBuf.toString('base64'),
      mimeType: 'application/pdf',
      fileName: 'compressed.pdf',
    });

    expect(res.hasFindings).toBe(true);
    expect(res.canRedactInPlace).toBe(false);
    expect(res.findings.some((f) => f.type === 'github_token')).toBe(true);
    expect(JSON.stringify(res)).not.toContain(ghToken);

    expect(() => scanner.applyRedaction(res.scanId)).toThrow(/cannot be safely redacted/i);
    expect(scanner.getActiveScanCount()).toBe(0);
  });

  it('zeroizes and removes volatile buffers on clearScan, purge, and TTL expiry', async () => {
    vi.useFakeTimers();
    const guard = new PasteGuard();
    const scanner = new DropPreflightScanner({ pasteGuard: guard, ttlMs: 5000 });
    const fillSpy = vi.spyOn(Buffer.prototype, 'fill');

    const r1 = await scanner.scanPayload({ text: 'token=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaa' });
    const r2 = await scanner.scanPayload({ text: 'token=ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbb' });
    const r3 = await scanner.scanPayload({ text: 'token=ghp_cccccccccccccccccccccccccccc' });
    expect(scanner.getActiveScanCount()).toBe(3);

    expect(scanner.clearScan(r1.scanId)).toBe(true);
    expect(scanner.clearScan(r1.scanId)).toBe(false);
    expect(scanner.getActiveScanCount()).toBe(2);
    expect(fillSpy).toHaveBeenCalledWith(0);

    // Advance past TTL so r2 and r3 auto-purge
    vi.advanceTimersByTime(5001);
    expect(scanner.getActiveScanCount()).toBe(0);
    expect(scanner.clearScan(r2.scanId)).toBe(false);
    expect(scanner.clearScan(r3.scanId)).toBe(false);

    // purge() clears all remaining scans immediately
    await scanner.scanPayload({ text: 'token=ghp_dddddddddddddddddddddddddddd' });
    await scanner.scanPayload({ text: 'token=ghp_eeeeeeeeeeeeeeeeeeeeeeeeeeee' });
    expect(scanner.getActiveScanCount()).toBe(2);
    expect(scanner.purge()).toBe(2);
    expect(scanner.getActiveScanCount()).toBe(0);
  });

  it('performs zero disk writes and zero cloud egress during scanning and redaction', async () => {
    const fetchMock = vi.fn().mockRejectedValue(new Error('No network allowed'));
    vi.stubGlobal('fetch', fetchMock);

    // Confirm scanner module itself has zero filesystem imports/writes
    const source = fs.readFileSync(
      path.join(__dirname, 'dropPreflightScanner.ts'),
      'utf8'
    );
    expect(source).not.toMatch(/from\s+['"](?:node:)?fs['"]/);
    expect(source).not.toMatch(/\bwriteFile\b|\bappendFile\b|\bmkdtemp\b/);

    const completeStructured = vi.fn().mockResolvedValue({
      isSecret: false,
      detectedTypes: [],
      confidence: 0.1,
    });
    const guard = new PasteGuard({
      aiOrchestrator: {
        getStatusSnapshot: vi.fn().mockResolvedValue({
          enabled: true,
          providers: [
            {
              id: 'embedded-micro',
              locality: 'on-device',
              available: true,
              capabilities: ['classify_secret'],
            },
          ],
        }),
        completeStructured,
      } as any,
    });

    const scanner = new DropPreflightScanner({ pasteGuard: guard });
    const res = await scanner.scanPayload({
      text: 'api=sk-proj-1234567890abcdefghijklmnop',
    });
    expect(res.hasFindings).toBe(true);
    scanner.applyRedaction(res.scanId);

    // Also verify zero cloud egress on a clean note when local micro-AI is invoked
    await scanner.scanPayload({ text: 'harmless meeting agenda' });
    expect(completeStructured).toHaveBeenCalledWith(
      expect.any(String),
      'harmless meeting agenda',
      'classify-secret-v1',
      expect.objectContaining({ allowCloud: false, tier: 1 })
    );
    expect(fetchMock).not.toHaveBeenCalled();

    vi.unstubAllGlobals();
  });

  it('masks unknown and vault secret previews strictly as {{VOID_REDACTED}}', () => {
    expect(maskFindingPreview('super-secret-value', 'vault_secret', 'vault-fingerprint')).toBe(
      '{{VOID_REDACTED}}'
    );
    expect(maskFindingPreview('custom-entropy-blob', 'generic_secret', 'micro-ai')).toBe(
      '{{VOID_REDACTED}}'
    );
    expect(maskFindingPreview('AKIA1234567890ABCDEF', 'aws_access_key', 'deterministic')).toBe(
      'AKIA••••••'
    );
  });
});
