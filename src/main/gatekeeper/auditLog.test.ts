import * as fsPromises from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  AuditLog,
  GENESIS_HASH,
  canonicalizeJson,
  computeEntryHash,
  sanitizeTargetHandle,
  verifyAuditChain,
} from './auditLog';

describe('AuditLog', () => {
  let tempDir: string;
  let logPath: string;

  beforeEach(async () => {
    tempDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'void-audit-test-'));
    logPath = path.join(tempDir, 'nested', 'audit-log.jsonl');
  });

  afterEach(async () => {
    await fsPromises.rm(tempDir, { recursive: true, force: true });
  });

  it('appends genesis and hash-chained entries and verifies cleanly', async () => {
    const log = new AuditLog({ filePath: logPath });

    const e1 = await log.append({
      eventType: 'vault_read',
      caller: { id: 'dashboard', verified: true },
      targetHandle: 'void://personal/github/alice',
      decision: 'approved',
      touchVerified: false,
      metadata: { vaultId: 'personal', operation: 'get' },
    });

    const e2 = await log.append({
      eventType: 'clipboard_copy',
      caller: { id: 'quick-access', pid: 4242, verified: true },
      targetHandle: 'void://personal/github/alice',
      decision: 'approved',
      touchVerified: true,
      metadata: { field: 'password', copied: true },
    });

    expect(e1.prevHash).toBe(GENESIS_HASH);
    expect(e2.prevHash).toBe(e1.entryHash);
    expect(e1.entryHash).toMatch(/^[0-9a-f]{64}$/);
    expect(e2.entryHash).toMatch(/^[0-9a-f]{64}$/);

    const verification = await verifyAuditChain(logPath);
    expect(verification).toEqual({
      valid: true,
      totalEntries: 2,
      lastHash: e2.entryHash,
    });

    if (process.platform !== 'win32') {
      const fileStat = await fsPromises.stat(logPath);
      expect(fileStat.mode & 0o777).toBe(0o600);
      const dirStat = await fsPromises.stat(path.dirname(logPath));
      expect(dirStat.mode & 0o777).toBe(0o700);
    }
  });

  it('detects empty or missing files as valid with 0 entries', async () => {
    const verification = await verifyAuditChain(logPath);
    expect(verification).toEqual({
      valid: true,
      totalEntries: 0,
      lastHash: GENESIS_HASH,
    });
  });

  it('detects modified, deleted, reordered, inserted, and corrupted lines', async () => {
    const log = new AuditLog({ filePath: logPath });
    const e1 = await log.append({
      eventType: 'vault_read',
      caller: { id: 'dashboard' },
      targetHandle: 'void://work/entry-1',
      decision: 'approved',
      touchVerified: false,
    });
    const e2 = await log.append({
      eventType: 'vault_write',
      caller: { id: 'dashboard' },
      targetHandle: 'void://work/entry-2',
      decision: 'approved',
      touchVerified: false,
    });
    const e3 = await log.append({
      eventType: 'policy_deny',
      caller: { id: 'agent-x' },
      targetHandle: 'void://work/entry-3',
      decision: 'denied',
      touchVerified: false,
    });

    // 1. Modified line
    const tamperedPath1 = path.join(tempDir, 'tampered-edit.jsonl');
    await fsPromises.writeFile(
      tamperedPath1,
      [JSON.stringify(e1), JSON.stringify({ ...e2, decision: 'denied' }), JSON.stringify(e3)].join('\n') + '\n',
      'utf8'
    );
    const resEdit = await verifyAuditChain(tamperedPath1);
    expect(resEdit.valid).toBe(false);
    expect(resEdit.firstInvalidLine).toBe(2);
    expect(resEdit.reason).toMatch(/hash mismatch|modified/i);

    // 2. Deleted middle line
    const tamperedPath2 = path.join(tempDir, 'tampered-delete.jsonl');
    await fsPromises.writeFile(
      tamperedPath2,
      [JSON.stringify(e1), JSON.stringify(e3)].join('\n') + '\n',
      'utf8'
    );
    const resDelete = await verifyAuditChain(tamperedPath2);
    expect(resDelete.valid).toBe(false);
    expect(resDelete.firstInvalidLine).toBe(2);
    expect(resDelete.reason).toMatch(/prevHash/i);

    // 3. Deleted genesis line
    const tamperedPath3 = path.join(tempDir, 'tampered-delete-genesis.jsonl');
    await fsPromises.writeFile(
      tamperedPath3,
      [JSON.stringify(e2), JSON.stringify(e3)].join('\n') + '\n',
      'utf8'
    );
    const resDelGenesis = await verifyAuditChain(tamperedPath3);
    expect(resDelGenesis.valid).toBe(false);
    expect(resDelGenesis.firstInvalidLine).toBe(1);
    expect(resDelGenesis.reason).toMatch(/genesis/i);

    // 4. Reordered lines
    const tamperedPath4 = path.join(tempDir, 'tampered-reorder.jsonl');
    await fsPromises.writeFile(
      tamperedPath4,
      [JSON.stringify(e2), JSON.stringify(e1), JSON.stringify(e3)].join('\n') + '\n',
      'utf8'
    );
    const resReorder = await verifyAuditChain(tamperedPath4);
    expect(resReorder.valid).toBe(false);
    expect(resReorder.firstInvalidLine).toBe(1);

    // 5. Inserted forged line
    const forgedWithoutHash = {
      timestamp: new Date().toISOString(),
      eventId: 'forged-id',
      prevHash: e1.entryHash,
      eventType: 'vault_read' as const,
      caller: { id: 'mallory' },
      targetHandle: 'void://work/forged',
      decision: 'approved' as const,
      touchVerified: false,
    };
    const forged = { ...forgedWithoutHash, entryHash: computeEntryHash(forgedWithoutHash) };
    const tamperedPath5 = path.join(tempDir, 'tampered-insert.jsonl');
    await fsPromises.writeFile(
      tamperedPath5,
      [JSON.stringify(e1), JSON.stringify(forged), JSON.stringify(e2), JSON.stringify(e3)].join('\n') + '\n',
      'utf8'
    );
    const resInsert = await verifyAuditChain(tamperedPath5);
    expect(resInsert.valid).toBe(false);
    expect(resInsert.firstInvalidLine).toBe(3);

    // 6. Corrupted JSON
    const tamperedPath6 = path.join(tempDir, 'tampered-json.jsonl');
    await fsPromises.writeFile(
      tamperedPath6,
      [JSON.stringify(e1), '{not valid json', JSON.stringify(e3)].join('\n') + '\n',
      'utf8'
    );
    const resJson = await verifyAuditChain(tamperedPath6);
    expect(resJson.valid).toBe(false);
    expect(resJson.firstInvalidLine).toBe(2);
    expect(resJson.reason).toMatch(/malformed json/i);
  });

  it('serializes concurrent append calls without racing or corrupting the chain', async () => {
    const log = new AuditLog({ filePath: logPath });
    const total = 25;
    const entries = await Promise.all(
      Array.from({ length: total }, (_, idx) =>
        log.append({
          eventType: idx % 2 === 0 ? 'vault_read' : 'clipboard_copy',
          caller: { id: `worker-${idx}` },
          targetHandle: `void://team/secret-${idx}`,
          decision: 'approved',
          touchVerified: idx % 3 === 0,
          metadata: { seq: idx },
        })
      )
    );

    expect(entries).toHaveLength(total);
    for (let i = 1; i < entries.length; i++) {
      expect(entries[i].prevHash).toBe(entries[i - 1].entryHash);
    }

    const verification = await log.verify();
    expect(verification.valid).toBe(true);
    expect(verification.totalEntries).toBe(total);
    expect(verification.lastHash).toBe(entries[total - 1].entryHash);
  });

  it('strictly redacts all forbidden secret keys recursively and sanitizes target handles', async () => {
    const log = new AuditLog({ filePath: logPath });
    const forbiddenValues = [
      'PLAIN_PASSWORD_123',
      'TOP_SECRET_VALUE',
      'PIN_9988',
      'PASSPHRASE_XYZ',
      'TOKEN_ABC',
      'RAW_BODY_TEXT',
      'BODY_TEXT',
      'AES_KEY_VAL',
      'deadbeefcafebabe',
      'PRIVATE_KEY_DATA',
      'IDENTITY_DATA',
      'Bearer super-secret',
      'session=secret-cookie',
      'sk-live-secret-api-key',
      '123456-totp',
      '654321-otp',
      'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ',
    ];

    const entry = await log.append({
      eventType: 'vault_read',
      caller: {
        id: 'void-ui\n\r\t',
        pid: 123,
        executablePath: '/usr/bin/void',
        verified: true,
        // @ts-expect-error testing runtime stripping of forbidden keys
        password: forbiddenValues[0],
        secret: forbiddenValues[1],
        apiKey: forbiddenValues[13],
      },
      targetHandle: 'https://user:pass123@example.com/path/to/item?token=secret-query#secret-frag\n',
      decision: 'approved',
      touchVerified: false,
      metadata: {
        safeKey: 'ok',
        safeCount: 3,
        safeFlag: true,
        password: forbiddenValues[0],
        Secret: forbiddenValues[1],
        pin: forbiddenValues[2],
        passphrase: forbiddenValues[3],
        token: forbiddenValues[4],
        rawBody: forbiddenValues[5],
        body: forbiddenValues[6],
        aesKey: forbiddenValues[7],
        aesKeyHex: forbiddenValues[8],
        privateKey: forbiddenValues[9],
        identity: forbiddenValues[10],
        authorization: forbiddenValues[11],
        cookie: forbiddenValues[12],
        apiKey: forbiddenValues[13],
        api_key: forbiddenValues[13],
        totp: forbiddenValues[14],
        otp: forbiddenValues[15],
        nested: {
          password: forbiddenValues[0],
          private_key: forbiddenValues[9],
        },
        ageNote: forbiddenValues[16],
      },
    });

    expect(entry.targetHandle).toBe('https://example.com/path/to/item');
    expect(entry.caller.id).toBe('void-ui');
    expect(entry.metadata).toEqual({
      safeKey: 'ok',
      safeCount: 3,
      safeFlag: true,
      ageNote: '[REDACTED]',
    });

    const rawFile = await fsPromises.readFile(logPath, 'utf8');
    for (const value of forbiddenValues) {
      expect(rawFile).not.toContain(value);
    }
    expect(rawFile).not.toContain('pass123');
    expect(rawFile).not.toContain('secret-query');
    expect(rawFile).not.toContain('secret-frag');

    expect(sanitizeTargetHandle('void://work/a/b\r\n?x=1#y')).toBe('void://work/a/b');
  });

  it('produces deterministic canonical JSON regardless of key insertion order', () => {
    const a = canonicalizeJson({ b: 1, a: { z: true, y: 2 } });
    const b = canonicalizeJson({ a: { y: 2, z: true }, b: 1 });
    expect(a).toBe(b);
  });

  it('supports querying with caller, targetHandle, eventType, decision, date range, touchVerified, and pagination', async () => {
    const log = new AuditLog({ filePath: logPath });
    await log.append({
      timestamp: '2026-01-10T10:00:00.000Z',
      eventType: 'vault_read',
      caller: { id: 'dashboard' },
      targetHandle: 'void://personal/email',
      decision: 'approved',
      touchVerified: false,
    });
    await log.append({
      timestamp: '2026-01-15T12:00:00.000Z',
      eventType: 'clipboard_copy',
      caller: { id: 'quick-access' },
      targetHandle: 'void://work/aws',
      decision: 'approved',
      touchVerified: true,
    });
    await log.append({
      timestamp: '2026-01-20T18:00:00.000Z',
      eventType: 'policy_deny',
      caller: { id: 'cli-agent' },
      targetHandle: 'void://work/prod-db',
      decision: 'denied',
      touchVerified: false,
    });

    expect(await log.query({ caller: 'quick' })).toHaveLength(1);
    expect(await log.query({ targetHandle: 'void://work/' })).toHaveLength(2);
    expect(await log.query({ eventType: 'policy_deny' })).toHaveLength(1);
    expect(await log.query({ decision: 'denied' })).toHaveLength(1);
    expect(await log.query({ touchVerified: true })).toHaveLength(1);
    expect(
      await log.query({ fromTimestamp: '2026-01-12', toTimestamp: '2026-01-16' })
    ).toHaveLength(1);

    const paged = await log.query({ newestFirst: true, offset: 1, limit: 1 });
    expect(paged).toHaveLength(1);
    expect(paged[0].targetHandle).toBe('void://work/aws');
  });

  it('rotates logs with a verifiable chained checkpoint and exports JSONL with summary', async () => {
    const log = new AuditLog({ filePath: logPath });
    await log.append({
      eventType: 'vault_read',
      caller: { id: 'dashboard' },
      targetHandle: 'void://personal/one',
      decision: 'approved',
      touchVerified: false,
    });
    const lastBeforeRotate = await log.append({
      eventType: 'vault_write',
      caller: { id: 'dashboard' },
      targetHandle: 'void://personal/two',
      decision: 'approved',
      touchVerified: false,
    });

    const rotation = await log.rotate();
    expect(rotation.archivedEntries).toBe(2);
    expect(rotation.archiveFileName).toMatch(/^audit-log\..+\.jsonl$/);

    const archiveCheck = await verifyAuditChain(rotation.archivePath);
    expect(archiveCheck.valid).toBe(true);
    expect(archiveCheck.totalEntries).toBe(2);
    expect(archiveCheck.lastHash).toBe(lastBeforeRotate.entryHash);

    const afterRotate = await log.append({
      eventType: 'clipboard_copy',
      caller: { id: 'quick-access' },
      targetHandle: 'void://personal/three',
      decision: 'approved',
      touchVerified: true,
    });

    const currentCheck = await log.verify();
    expect(currentCheck.valid).toBe(true);
    expect(currentCheck.totalEntries).toBe(2); // checkpoint + 1 entry
    expect(currentCheck.anchoredFrom).toBe(lastBeforeRotate.entryHash);
    expect(currentCheck.lastHash).toBe(afterRotate.entryHash);

    const exported = await log.exportJsonl();
    expect(exported.entryCount).toBe(2);
    expect(exported.verification.valid).toBe(true);
    expect(exported.jsonl.trim().split('\n')).toHaveLength(2);

    const stats = await log.getStats();
    expect(stats.totalEntries).toBe(2);
    expect(stats.fileSizeBytes).toBeGreaterThan(0);
    expect(stats.chainValid).toBe(true);
    expect(stats.lastEventTimestamp).toBe(afterRotate.timestamp);
    expect(stats.lastHash).toBe(afterRotate.entryHash);
  });

  it('records Void Drop lifecycle events and strips secret payload fields and URL fragments', async () => {
    const log = new AuditLog({ filePath: logPath });
    const secretText = 'SUPER-SECRET-DROPPED-TEXT';
    const aesKey = 'deadbeef'.repeat(8);
    const fragmentUrl = `https://duhruh.me/void/drop.html#relay.local.sess123456789012.${aesKey}`;

    await log.append({
      eventType: 'void_drop_create',
      caller: { id: 'void-drop', verified: true },
      targetHandle: `void-drop://sess123456789012#${aesKey}`,
      decision: 'approved',
      touchVerified: false,
      metadata: {
        isFile: false,
        maxAccess: 1,
        ttlSeconds: 300,
        text: secretText,
        aesKeyHex: aesKey,
        url: fragmentUrl,
        preparedGpgPayload: '-----BEGIN PGP MESSAGE-----SECRET',
        signature: '-----BEGIN PGP SIGNATURE-----SECRET',
      },
    });

    await log.append({
      eventType: 'void_drop_consume',
      caller: { id: 'void-drop', verified: true },
      targetHandle: 'void-drop://sess123456789012',
      decision: 'approved',
      touchVerified: false,
      metadata: { isFile: false, maxAccess: 1, ttlSeconds: 300 },
    });

    await log.append({
      eventType: 'void_drop_expire',
      caller: { id: 'void-drop', verified: true },
      targetHandle: 'void-drop://sess123456789012',
      decision: 'approved',
      touchVerified: false,
      metadata: { isFile: false, maxAccess: 1, ttlSeconds: 300 },
    });

    const verification = await log.verify();
    expect(verification.valid).toBe(true);
    expect(verification.totalEntries).toBe(3);

    const rawLog = await fsPromises.readFile(logPath, 'utf8');
    expect(rawLog).not.toContain(secretText);
    expect(rawLog).not.toContain(aesKey);
    expect(rawLog).not.toContain('BEGIN PGP MESSAGE');
    expect(rawLog).not.toContain('BEGIN PGP SIGNATURE');
    expect(rawLog).not.toContain('#');

    const creates = await log.query({ eventType: 'void_drop_create' });
    expect(creates).toHaveLength(1);
    expect(creates[0].targetHandle).toBe('void-drop://sess123456789012');
    expect(creates[0].metadata).toEqual({ isFile: false, maxAccess: 1, ttlSeconds: 300 });
  });
});
