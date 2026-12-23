import { Readable } from 'stream';
import { describe, it, expect, vi } from 'vitest';
import {
  computeBinaryParityHash,
  computeEntryParityHash,
  HNDL_FRESH_REPO_EXPLANATION,
  runMigrationPreflight,
  runVaultMigration,
} from './migrationWizard';
import type {
  RecipientInfo,
  VaultBackend,
  VaultEntry,
  VaultEntrySummary,
} from './types';

function createInMemoryBackend(
  id: string,
  kind: VaultBackend['kind'],
  initialEntries: VaultEntry[] = [],
  initialBinaries: Record<string, Buffer> = {}
): VaultBackend & {
  entries: Map<string, VaultEntry>;
  binaries: Map<string, Buffer>;
  putCalls: number;
  deleteCalls: number;
  writeBinaryCalls: number;
} {
  const entries = new Map<string, VaultEntry>();
  const binaries = new Map<string, Buffer>();
  for (const entry of initialEntries) {
    entries.set(entry.path || entry.id, { ...entry, metadata: { ...entry.metadata }, tags: [...entry.tags] });
  }
  for (const [k, buf] of Object.entries(initialBinaries)) {
    binaries.set(k, Buffer.from(buf));
  }

  let nextUuid = 1;
  const backend: VaultBackend & {
    entries: Map<string, VaultEntry>;
    binaries: Map<string, Buffer>;
    putCalls: number;
    deleteCalls: number;
    writeBinaryCalls: number;
  } = {
    id,
    kind,
    supportsEncryptedIndex: kind === 'void-native',
    supportsNativePQ: kind !== 'gopass',
    entries,
    binaries,
    putCalls: 0,
    deleteCalls: 0,
    writeBinaryCalls: 0,
    async list(): Promise<VaultEntrySummary[]> {
      return Array.from(entries.values()).map((e) => ({
        id: e.id,
        path: e.path,
        type: e.type,
        tags: [...e.tags],
        updatedAt: e.updatedAt,
        brokerable: e.brokerable,
        vaultId: id,
      }));
    },
    async get(entryId: string): Promise<VaultEntry> {
      const byPath = entries.get(entryId);
      if (byPath) return { ...byPath, metadata: { ...byPath.metadata }, tags: [...byPath.tags] };
      for (const e of entries.values()) {
        if (e.id === entryId) {
          return { ...e, metadata: { ...e.metadata }, tags: [...e.tags] };
        }
      }
      throw new Error(`Entry not found: ${entryId}`);
    },
    async put(entry: VaultEntry): Promise<void> {
      backend.putCalls += 1;
      const key = entry.path || entry.id;
      const assignedId = kind === 'void-native' ? `uuid-${nextUuid++}` : key;
      entries.set(key, {
        ...entry,
        id: assignedId,
        path: key,
        metadata: { ...entry.metadata },
        tags: [...entry.tags],
        vaultId: id,
      });
    },
    async delete(): Promise<void> {
      backend.deleteCalls += 1;
    },
    async readBinaryStream(entryId: string): Promise<NodeJS.ReadableStream> {
      const buf = binaries.get(entryId);
      if (!buf) {
        for (const e of entries.values()) {
          if (e.id === entryId && binaries.has(e.path)) {
            return Readable.from([Buffer.from(binaries.get(e.path)!)]);
          }
        }
        throw new Error(`Binary not found: ${entryId}`);
      }
      return Readable.from([Buffer.from(buf)]);
    },
    async writeBinaryStream(entryId: string, stream: NodeJS.ReadableStream): Promise<void> {
      backend.writeBinaryCalls += 1;
      const chunks: Buffer[] = [];
      for await (const chunk of stream as AsyncIterable<Buffer | Uint8Array>) {
        chunks.push(Buffer.from(chunk));
      }
      binaries.set(entryId, Buffer.concat(chunks));
    },
    async sync(): Promise<void> {},
    async getRecipients(): Promise<RecipientInfo[]> {
      return [];
    },
  };
  return backend;
}

const PQ_RECIPIENT_1: RecipientInfo = {
  id: 'age1pq1primaryrecipient0000000000000000000000000000000000',
  kind: 'age-pq',
  isPostQuantum: true,
};

const PQ_RECIPIENT_2: RecipientInfo = {
  id: 'age1pq1backuprecipient00000000000000000000000000000000000',
  kind: 'age-pq',
  isPostQuantum: true,
};

const CLASSICAL_AGE_RECIPIENT: RecipientInfo = {
  id: 'age1classicalrecipient00000000000000000000000000000000000',
  kind: 'age',
  isPostQuantum: false,
};

describe('migrationWizard', () => {
  describe('runMigrationPreflight', () => {
    it('blocks migration when only 1 recipient is provided without backup confirmation', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass', [
        {
          id: 'email/work',
          path: 'email/work',
          type: 'login',
          tags: ['work'],
          updatedAt: 100,
          brokerable: false,
          secret: 'pw',
          metadata: { username: 'alice' },
          body: '',
        },
      ]);

      const result = await runMigrationPreflight({
        source,
        targetPath: '/tmp/fresh-void-vault',
        recipients: [PQ_RECIPIENT_1],
        fsDeps: {
          readdir: vi.fn().mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' })),
        },
      });

      expect(result.ok).toBe(false);
      expect(result.sourceEntryCount).toBe(1);
      expect(result.hasBackupRecipient).toBe(false);
      expect(result.hasPqRecipient).toBe(true);
      expect(result.targetPathEmpty).toBe(true);
      expect(result.blockers.some((b) => /backup|recovery/i.test(b))).toBe(true);
      expect(result.hndlExplanation).toBe(HNDL_FRESH_REPO_EXPLANATION);
    });

    it('allows single recipient when backup confirmation is explicitly checked (with warning)', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass');

      const result = await runMigrationPreflight({
        source,
        targetPath: '/tmp/fresh-void-vault',
        recipients: [PQ_RECIPIENT_1],
        hasBackupRecipientConfirmed: true,
        fsDeps: {
          readdir: vi.fn().mockResolvedValue([]),
        },
      });

      expect(result.ok).toBe(true);
      expect(result.blockers).toHaveLength(0);
      expect(result.warnings.some((w) => /single recipient/i.test(w))).toBe(true);
    });

    it('passes cleanly with 2 PQ recipients and empty fresh repo path', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass', [
        {
          id: 'a',
          path: 'a',
          type: 'login',
          tags: [],
          updatedAt: 1,
          brokerable: false,
          secret: 's',
          metadata: {},
          body: '',
        },
        {
          id: 'b.bin',
          path: 'b.bin',
          type: 'binary',
          tags: [],
          updatedAt: 2,
          brokerable: false,
          secret: '',
          metadata: {},
          body: '',
        },
      ]);

      const result = await runMigrationPreflight({
        source,
        targetPath: '/tmp/fresh-void-vault',
        targetKind: 'void-native',
        preferredVcs: 'jj',
        recipients: [PQ_RECIPIENT_1, PQ_RECIPIENT_2],
        fsDeps: {
          readdir: vi.fn().mockResolvedValue([]),
        },
      });

      expect(result.ok).toBe(true);
      expect(result.sourceEntryCount).toBe(2);
      expect(result.sourceBinaryCount).toBe(1);
      expect(result.hasBackupRecipient).toBe(true);
      expect(result.hasPqRecipient).toBe(true);
      expect(result.warnings).toHaveLength(0);
    });

    it('blocks migration when target repository path is non-empty and warns on in-place request', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass');

      const result = await runMigrationPreflight({
        source,
        targetPath: '/tmp/existing-vault',
        recipients: [CLASSICAL_AGE_RECIPIENT, PQ_RECIPIENT_2],
        inPlaceRequested: true,
        fsDeps: {
          readdir: vi.fn().mockResolvedValue(['.git', 'existing.gpg']),
        },
      });

      expect(result.ok).toBe(false);
      expect(result.targetPathEmpty).toBe(false);
      expect(result.blockers.some((b) => /already contains/i.test(b))).toBe(true);
      expect(result.warnings.some((w) => /in-place/i.test(w))).toBe(true);
    });
  });

  describe('runVaultMigration', () => {
    it('migrates login and binary entries strictly in RAM with verified SHA-256 parity and leaves source untouched', async () => {
      const binPayload = Buffer.from('0123456789binary-secret-payload-with-zero-temp-files');
      const sourceEntries: VaultEntry[] = [
        {
          id: 'personal/banking/chase',
          path: 'personal/banking/chase',
          type: 'login',
          tags: ['finance', 'bank'],
          updatedAt: 1700000000000,
          brokerable: false,
          secret: 'hunter2!',
          metadata: { url: 'https://chase.com', username: 'alice' },
          body: 'recovery note',
        },
        {
          id: 'attachments/recovery.pdf',
          path: 'attachments/recovery.pdf',
          type: 'binary',
          tags: ['backup'],
          updatedAt: 1700000001000,
          brokerable: false,
          secret: '',
          metadata: { filename: 'recovery.pdf' },
          body: '',
        },
      ];

      const source = createInMemoryBackend('legacy-gpg', 'gopass', sourceEntries, {
        'attachments/recovery.pdf': binPayload,
      });
      const target = createInMemoryBackend('personal-pq', 'void-native');
      const progressEvents: string[] = [];

      const result = await runVaultMigration({
        source,
        target,
        recipients: [PQ_RECIPIENT_1, PQ_RECIPIENT_2],
        onProgress: (p) => progressEvents.push(`${p.status}:${p.completed}/${p.total}`),
      });

      expect(result.ok).toBe(true);
      expect(result.verifiedParity).toBe(true);
      expect(result.cancelled).toBe(false);
      expect(result.totalEntries).toBe(2);
      expect(result.migratedEntries).toBe(2);
      expect(result.binaryEntries).toBe(1);
      expect(result.mismatches).toHaveLength(0);
      expect(result.errors).toHaveLength(0);
      expect(result.sourceDigest).toBe(result.targetDigest);
      expect(result.sourceDigest).toMatch(/^[0-9a-f]{64}$/);

      // Source MUST remain completely untouched
      expect(source.putCalls).toBe(0);
      expect(source.deleteCalls).toBe(0);
      expect(source.writeBinaryCalls).toBe(0);

      // Binary bytes copied identically
      const copied = target.binaries.get('attachments/recovery.pdf');
      expect(copied).toBeDefined();
      expect(computeBinaryParityHash(copied!)).toBe(computeBinaryParityHash(binPayload));

      // Entry parity hash matches despite void-native assigning UUIDs
      const migratedLogin = await target.get('personal/banking/chase', {});
      expect(migratedLogin.id).toMatch(/^uuid-/);
      expect(computeEntryParityHash(migratedLogin)).toBe(computeEntryParityHash(sourceEntries[0]));

      expect(progressEvents.some((e) => e.startsWith('completed:2/2'))).toBe(true);
    });

    it('detects SHA-256 parity mismatch when target alters entry content', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass', [
        {
          id: 'service/api',
          path: 'service/api',
          type: 'api_credential',
          tags: [],
          updatedAt: 1,
          brokerable: false,
          secret: 'sk-live-secret',
          metadata: {},
          body: '',
        },
      ]);
      const target = createInMemoryBackend('target-pq', 'void-native');
      const originalPut = target.put.bind(target);
      target.put = async (entry, ctx) => {
        await originalPut({ ...entry, secret: 'corrupted-secret' }, ctx);
      };

      const result = await runVaultMigration({
        source,
        target,
        recipients: [PQ_RECIPIENT_1, PQ_RECIPIENT_2],
      });

      expect(result.ok).toBe(false);
      expect(result.verifiedParity).toBe(false);
      expect(result.mismatches).toHaveLength(1);
      expect(result.mismatches[0].path).toBe('service/api');
      expect(result.sourceDigest).not.toBe(result.targetDigest);
    });

    it('cancels cleanly on AbortSignal and leaves source completely untouched', async () => {
      const entries: VaultEntry[] = Array.from({ length: 4 }, (_, i) => ({
        id: `entry-${i}`,
        path: `entry-${i}`,
        type: 'login' as const,
        tags: [],
        updatedAt: i,
        brokerable: false,
        secret: `secret-${i}`,
        metadata: {},
        body: '',
      }));
      const source = createInMemoryBackend('legacy-gpg', 'gopass', entries);
      const target = createInMemoryBackend('target-pq', 'void-native');

      const controller = new AbortController();
      const result = await runVaultMigration({
        source,
        target,
        signal: controller.signal,
        onProgress: (p) => {
          if (p.completed === 1 && p.status === 'migrating') {
            controller.abort();
          }
        },
      });

      expect(result.ok).toBe(false);
      expect(result.cancelled).toBe(true);
      expect(result.verifiedParity).toBe(false);
      expect(result.migratedEntries).toBeLessThan(entries.length);
      expect(source.putCalls).toBe(0);
      expect(source.deleteCalls).toBe(0);
    });

    it('reports partial failure cleanly and leaves source untouched', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass', [
        {
          id: 'good',
          path: 'good',
          type: 'login',
          tags: [],
          updatedAt: 1,
          brokerable: false,
          secret: 'ok',
          metadata: {},
          body: '',
        },
        {
          id: 'bad',
          path: 'bad',
          type: 'login',
          tags: [],
          updatedAt: 2,
          brokerable: false,
          secret: 'boom',
          metadata: {},
          body: '',
        },
      ]);
      const originalGet = source.get.bind(source);
      source.get = async (id, ctx) => {
        if (id === 'bad') {
          throw new Error('gpg decryption failed');
        }
        return originalGet(id, ctx);
      };

      const target = createInMemoryBackend('target-pq', 'void-native');
      const result = await runVaultMigration({ source, target });

      expect(result.ok).toBe(false);
      expect(result.cancelled).toBe(false);
      expect(result.verifiedParity).toBe(false);
      expect(result.migratedEntries).toBe(1);
      expect(result.errors).toHaveLength(1);
      expect(result.errors[0].path).toBe('bad');
      expect(source.putCalls).toBe(0);
      expect(source.deleteCalls).toBe(0);
    });
  });

  describe('Wave R3 hardening checks', () => {
    it('rejects targetPath equal to or nested inside sourcePath via realpath resolution', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass', []);
      const realpath = vi.fn(async (p: string) =>
        p.replace(/symlink-store/i, ['real', 'source-store'].join(p.includes('\\') ? '\\' : '/'))
      );
      const readdir = vi.fn().mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }));

      const nested = await runMigrationPreflight({
        source,
        sourcePath: '/symlink-store',
        targetPath: '/real/source-store/migrated-pq',
        recipients: [PQ_RECIPIENT_1, PQ_RECIPIENT_2],
        fsDeps: { readdir, realpath },
      });

      expect(nested.ok).toBe(false);
      expect(nested.checks.some((c) => c.id === 'target-not-nested' && c.severity === 'fail')).toBe(true);
    });

    it('deduplicates repeated recipient IDs so pasting one key twice does not pass backup gate', async () => {
      const source = createInMemoryBackend('legacy-gpg', 'gopass', []);
      const readdir = vi.fn().mockRejectedValue(Object.assign(new Error('ENOENT'), { code: 'ENOENT' }));

      const res = await runMigrationPreflight({
        source,
        targetPath: '/tmp/fresh-dedupe-target',
        recipients: [PQ_RECIPIENT_1, { ...PQ_RECIPIENT_1 }],
        fsDeps: { readdir },
      });

      expect(res.ok).toBe(false);
      expect(res.recipientCount).toBe(1);
      expect(res.hasBackupRecipient).toBe(false);
    });

    it('includes brokerable and canonical policy in computeEntryParityHash', () => {
      const base: VaultEntry = {
        id: 'api/stripe',
        path: 'api/stripe',
        type: 'api_credential',
        tags: ['prod'],
        updatedAt: 100,
        brokerable: true,
        secret: 'sk_live_123',
        metadata: { owner: 'ops' },
        body: '',
        policy: {
          brokerable: true,
          allow_raw_read: false,
          allowed_hosts: ['api.stripe.com', 'files.stripe.com'],
          require_touch: true,
          max_lease_seconds: 60,
        },
      };

      const reorderedHosts: VaultEntry = {
        ...base,
        policy: {
          ...base.policy!,
          allowed_hosts: ['files.stripe.com', 'api.stripe.com'],
        },
      };
      expect(computeEntryParityHash(base)).toBe(computeEntryParityHash(reorderedHosts));

      const changedPolicy: VaultEntry = {
        ...base,
        policy: {
          ...base.policy!,
          allow_raw_read: true,
        },
      };
      expect(computeEntryParityHash(base)).not.toBe(computeEntryParityHash(changedPolicy));

      const changedBrokerable: VaultEntry = {
        ...base,
        brokerable: false,
      };
      expect(computeEntryParityHash(base)).not.toBe(computeEntryParityHash(changedBrokerable));
    });
  });
});
