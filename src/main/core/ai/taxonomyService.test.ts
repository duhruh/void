import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type {
  AccessContext,
  CryptoProvider,
  IdentityRef,
  RecipientInfo,
  VaultBackend,
  VaultEntry,
  VaultEntrySummary,
  VcsSyncAdapter,
} from '../types';
import { AiOrchestrator } from './orchestrator';
import { detectTier0Markers } from './scrubber';
import { AI_INDEX_FILENAME, SemanticIndexManager } from './semanticIndexManager';
import {
  TAXONOMY_STALE_DAYS_THRESHOLD,
  TaxonomyService,
  buildTier2MetadataSnapshot,
  detectDeterministicHygiene,
  validateTaxonomyTargetPath,
  type TaxonomyOperation,
} from './taxonomyService';
import type { AiProvider, AiRequestContext } from './types';

const DAY_MS = 24 * 60 * 60 * 1000;
const FIXED_NOW = Date.UTC(2026, 11, 24, 12, 0, 0);

function createInMemoryBackend(
  initialEntries: VaultEntry[],
  options: { failOnMovePath?: string; failOnPutPath?: string; idChangesOnMove?: boolean } = {}
): { backend: VaultBackend; entries: Map<string, VaultEntry> } {
  const entries = new Map<string, VaultEntry>();
  for (const e of initialEntries) {
    entries.set(e.id, {
      ...e,
      tags: [...e.tags],
      metadata: { ...e.metadata },
    });
  }

  const backend: VaultBackend = {
    id: 'vault-main',
    kind: 'void-native',
    supportsEncryptedIndex: true,
    supportsNativePQ: true,
    async list(): Promise<VaultEntrySummary[]> {
      return Array.from(entries.values()).map((e) => ({
        id: e.id,
        path: e.path,
        type: e.type,
        tags: [...e.tags],
        updatedAt: e.updatedAt,
        brokerable: Boolean(e.policy?.brokerable),
      }));
    },
    async get(id: string): Promise<VaultEntry> {
      const found = entries.get(id);
      if (!found) throw new Error(`Entry not found: ${id}`);
      return {
        ...found,
        tags: [...found.tags],
        metadata: { ...found.metadata },
      };
    },
    async put(entry: VaultEntry): Promise<void> {
      if (options.failOnPutPath && entry.path === options.failOnPutPath) {
        throw new Error(`Simulated put failure at ${entry.path}`);
      }
      entries.set(entry.id, {
        ...entry,
        tags: [...entry.tags],
        metadata: { ...entry.metadata },
      });
    },
    async delete(id: string): Promise<void> {
      entries.delete(id);
    },
    async move(fromId: string, toPath: string, _ctx: AccessContext): Promise<void> {
      if (options.failOnMovePath && toPath === options.failOnMovePath) {
        throw new Error(`Simulated move failure to ${toPath}`);
      }
      const existing = entries.get(fromId);
      if (!existing) throw new Error(`Entry not found for move: ${fromId}`);
      if (options.idChangesOnMove) {
        const nextId = `id:${toPath}`;
        entries.delete(fromId);
        entries.set(nextId, {
          ...existing,
          id: nextId,
          path: toPath,
          tags: [...existing.tags],
          metadata: { ...existing.metadata },
        });
      } else {
        entries.set(fromId, {
          ...existing,
          path: toPath,
          tags: [...existing.tags],
          metadata: { ...existing.metadata },
        });
      }
    },
    async readBinaryStream(): Promise<NodeJS.ReadableStream> {
      throw new Error('not implemented');
    },
    async writeBinaryStream(): Promise<void> {
      throw new Error('not implemented');
    },
    async sync(): Promise<void> {},
    async getRecipients(): Promise<RecipientInfo[]> {
      return [{ id: 'age1testrecipient', kind: 'age' }];
    },
  };

  return { backend, entries };
}

function createFakeCryptoProvider(): CryptoProvider {
  const identity: IdentityRef = {
    id: 'test-id',
    label: 'Test Identity',
    provider: 'age',
  };
  return {
    kind: 'age',
    supportsPQ: true,
    async encrypt(plaintext: Uint8Array): Promise<Uint8Array> {
      // Deterministic reversible XOR envelope for testing encryption-at-rest path
      const out = new Uint8Array(plaintext.length);
      for (let i = 0; i < plaintext.length; i++) {
        out[i] = plaintext[i] ^ 0x5a;
      }
      return out;
    },
    async decrypt(ciphertext: Uint8Array): Promise<Uint8Array> {
      const out = new Uint8Array(ciphertext.length);
      for (let i = 0; i < ciphertext.length; i++) {
        out[i] = ciphertext[i] ^ 0x5a;
      }
      return out;
    },
    async listIdentities(): Promise<IdentityRef[]> {
      return [identity];
    },
    async healthCheck() {
      return { provider: 'age' as const, available: true, supportsPQ: true, checks: [] };
    },
  };
}

function createMockVcsAdapter(kind: 'jj' | 'git' = 'jj'): {
  adapter: VcsSyncAdapter;
  commits: Array<{ repoPath: string; message: string }>;
} {
  const commits: Array<{ repoPath: string; message: string }> = [];
  const adapter: VcsSyncAdapter = {
    kind,
    async detect() {
      return true;
    },
    async init() {},
    async commit(repoPath: string, message: string) {
      commits.push({ repoPath, message });
    },
    async sync() {
      return { ok: true, kind };
    },
    async status(repoPath: string) {
      return { kind, repoPath, clean: true, modifiedFiles: [], hasConflicts: false };
    },
  };
  return { adapter, commits };
}

function makeSampleEntries(): VaultEntry[] {
  const pemKey = '-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET_KEY_MATERIAL\n-----END OPENSSH PRIVATE KEY-----';
  const totpSeed = 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
  const apiKey = 'sk-proj-UltraSecretApiKeyValue1234567890abcdef';
  const ageKey = 'AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ';

  return [
    {
      id: 'e1',
      path: 'Work/github',
      type: 'login',
      tags: ['dev'],
      updatedAt: FIXED_NOW - 10 * DAY_MS,
      brokerable: false,
      secret: 'SuperSecretPassword!999',
      body: `recovery-code-alpha\n${pemKey}\n${ageKey}`,
      totpUri: totpSeed,
      metadata: {
        url: 'https://user:pass@github.com:443/login?token=secretQueryToken#frag',
        username: 'alice@example.com',
        notes: apiKey,
      },
    },
    {
      id: 'e2',
      path: 'work/github-old',
      type: 'login',
      tags: ['legacy'],
      updatedAt: FIXED_NOW - 210 * DAY_MS,
      brokerable: false,
      secret: 'OldGitHubPassword!888',
      body: 'private note about old github account',
      metadata: {
        website: 'https://www.github.com/signin',
        api_key: apiKey,
      },
    },
    {
      id: 'e3',
      path: 'work/infra/prod/k8s/cluster-admin',
      type: 'api_credential',
      tags: ['infra'],
      updatedAt: FIXED_NOW - 5 * DAY_MS,
      brokerable: true,
      secret: 'K8sBearerTokenSecret!777',
      body: 'cluster token body',
      metadata: {
        endpoint: 'https://k8s.internal.example.com/api/v1/secrets',
      },
    },
    {
      id: 'e4',
      path: 'archive/old-bank',
      type: 'login',
      tags: ['archive'],
      updatedAt: FIXED_NOW - 400 * DAY_MS,
      brokerable: false,
      secret: 'ArchivedBankPass!111',
      body: 'already archived',
      metadata: {
        url: 'https://bank.example.com',
      },
    },
  ];
}

function deterministicEmbed(texts: string[]): Promise<number[][]> {
  return Promise.resolve(
    texts.map((text) => {
      const lower = text.toLowerCase();
      return [
        lower.includes('github') ? 1 : 0,
        lower.includes('archive') ? 1 : 0,
        lower.includes('infra') || lower.includes('k8s') ? 1 : 0,
        Math.max(0.1, lower.length / 100),
      ];
    })
  );
}

describe('taxonomyService', () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'void-taxonomy-test-'));
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  describe('buildTier2MetadataSnapshot', () => {
    it('strictly excludes all Tier-0 secrets, passwords, bodies, TOTP seeds, private keys, and metadata values', () => {
      const entries = makeSampleEntries();
      const snapshot = buildTier2MetadataSnapshot(entries, 'vault-main', FIXED_NOW);
      const serialized = JSON.stringify(snapshot);

      // Zero Tier-0 markers
      expect(detectTier0Markers(serialized)).toEqual([]);

      // Zero secret values, bodies, usernames, query tokens, or credentials
      expect(serialized).not.toContain('SuperSecretPassword!999');
      expect(serialized).not.toContain('OldGitHubPassword!888');
      expect(serialized).not.toContain('K8sBearerTokenSecret!777');
      expect(serialized).not.toContain('SUPER_SECRET_KEY_MATERIAL');
      expect(serialized).not.toContain('JBSWY3DPEHPK3PXP');
      expect(serialized).not.toContain('UltraSecretApiKeyValue');
      expect(serialized).not.toContain('AGE-SECRET-KEY-1');
      expect(serialized).not.toContain('recovery-code-alpha');
      expect(serialized).not.toContain('alice@example.com');
      expect(serialized).not.toContain('user:pass@');
      expect(serialized).not.toContain('secretQueryToken');
      expect(serialized).not.toContain('#frag');
      expect(serialized).not.toContain('/api/v1/secrets');

      // Preserves non-secret Tier-2 metadata fields only
      const e1 = snapshot.entries.find((e) => e.id === 'e1')!;
      expect(e1.path).toBe('Work/github');
      expect(e1.type).toBe('login');
      expect(e1.tags).toEqual(['dev']);
      expect(e1.hostnames).toEqual(['github.com']);
      expect(e1.metadataKeys).toEqual(['notes', 'url', 'username']);
      expect(e1.updatedAt).toBe(FIXED_NOW - 10 * DAY_MS);
      expect(Object.keys(e1).sort()).toEqual(
        ['hostnames', 'id', 'metadataKeys', 'path', 'tags', 'type', 'updatedAt'].sort()
      );
    });

    it('scrubs Tier-0 markers accidentally embedded in tags, paths, or metadata keys', () => {
      const snapshot = buildTier2MetadataSnapshot(
        [
          {
            id: 'dirty-1',
            path: 'notes/key-check',
            type: 'note',
            tags: [
              'finance',
              'otpauth://totp/Bank:me?secret=JBSWY3DPEHPK3PXP',
              'AGE-SECRET-KEY-1AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
            ],
            metadata: {
              'password=hunter2supersecret': 'ignored',
              url: 'https://portal.example.org/auth?code=123',
            },
            updatedAt: FIXED_NOW,
          },
        ],
        'vault-main',
        FIXED_NOW
      );
      const serialized = JSON.stringify(snapshot);
      expect(detectTier0Markers(serialized)).toEqual([]);
      expect(serialized).not.toContain('JBSWY3DPEHPK3PXP');
      expect(serialized).not.toContain('hunter2supersecret');
      expect(serialized).not.toContain('AGE-SECRET-KEY-1');
      expect(snapshot.entries[0].tags).toEqual(['finance']);
      expect(snapshot.entries[0].hostnames).toEqual(['portal.example.org']);
    });
  });

  describe('detectDeterministicHygiene', () => {
    it('detects duplicate hostnames, stale entries (>180 days), casing mismatches, and deep nesting', () => {
      const snapshot = buildTier2MetadataSnapshot(makeSampleEntries(), 'vault-main', FIXED_NOW);
      const ops = detectDeterministicHygiene(snapshot, {
        staleDays: TAXONOMY_STALE_DAYS_THRESHOLD,
        now: FIXED_NOW,
      });

      // Duplicate hostname: github.com shared between Work/github (newer) and work/github-old (older)
      const dupOp = ops.find((o) => o.category === 'duplicate' && o.entryId === 'e2');
      expect(dupOp).toBeDefined();
      expect(dupOp!.kind).toBe('retag');
      expect(dupOp!.source).toBe('deterministic');
      expect(dupOp!.proposedTags).toContain('duplicate-candidate');

      // Stale entry: e2 is 210 days old; e4 is already archived so excluded
      const staleOp = ops.find((o) => o.category === 'stale' && o.entryId === 'e2');
      expect(staleOp).toBeDefined();
      expect(staleOp!.kind).toBe('archive');
      expect(staleOp!.targetPath).toBe('archive/work/github-old');
      expect(ops.find((o) => o.entryId === 'e4')).toBeUndefined();

      // Sprawl: Work/github casing mismatch (canonical is "work" with 2 occurrences vs "Work" with 1)
      const casingOp = ops.find((o) => o.category === 'sprawl' && o.entryId === 'e1');
      expect(casingOp).toBeDefined();
      expect(casingOp!.kind).toBe('move');
      expect(casingOp!.targetPath).toBe('work/github');

      // Sprawl: deep nesting (4 folders deep > 3)
      const deepOp = ops.find((o) => o.category === 'sprawl' && o.entryId === 'e3');
      expect(deepOp).toBeDefined();
      expect(deepOp!.kind).toBe('move');
      expect(deepOp!.targetPath).toBe('work/infra/cluster-admin');
    });

    it('detects single-entry top-level folder sprawl when threshold is exceeded', () => {
      const entries: VaultEntry[] = [];
      for (let i = 0; i < 8; i++) {
        entries.push({
          id: `s${i}`,
          path: `folder${i}/item${i}`,
          type: 'login',
          tags: [],
          updatedAt: FIXED_NOW,
          brokerable: false,
          secret: 'pw',
          body: '',
          metadata: {},
        });
      }
      const snapshot = buildTier2MetadataSnapshot(entries, 'vault-main', FIXED_NOW);
      const ops = detectDeterministicHygiene(snapshot, { now: FIXED_NOW });
      expect(ops.some((o) => o.category === 'sprawl' && o.targetPath?.startsWith('misc/'))).toBe(
        true
      );
    });
  });

  describe('TaxonomyService.analyze', () => {
    it('runs deterministic checks even when AI is disabled', async () => {
      const { backend } = createInMemoryBackend(makeSampleEntries());
      const orchestrator = new AiOrchestrator({
        initialConfig: {
          enabled: false,
          tier1Provider: 'disabled',
          tier2Provider: 'disabled',
        },
      });

      const service = new TaxonomyService({
        getVaultBackend: () => backend,
        aiOrchestrator: orchestrator,
        now: () => FIXED_NOW,
      });

      const plan = await service.analyze('vault-main');
      expect(plan.aiStatus).toBe('disabled');
      expect(plan.cloudActive).toBe(false);
      expect(plan.summary.deterministic).toBeGreaterThanOrEqual(3);
      expect(plan.summary.ai).toBe(0);
    });

    it('layers non-duplicate Tier-2 AI suggestions using strictly sanitized payload', async () => {
      const { backend } = createInMemoryBackend(makeSampleEntries());
      let capturedPayload = '';
      let capturedCtx: AiRequestContext | undefined;

      const localProvider: AiProvider = {
        id: 'local-runtime',
        kind: 'local-runtime',
        locality: 'on-device',
        capabilities: ['classify_secret'],
        async isAvailable() {
          return true;
        },
        async embed() {
          return [];
        },
        async completeStructured<T>(_sys: string, userPayload: string, _schemaId: string, ctx: AiRequestContext): Promise<T> {
          capturedPayload = userPayload;
          capturedCtx = ctx;
          return {
            suggestions: [
              // Duplicate of deterministic move on e1 (should be deduplicated)
              {
                entryId: 'e1',
                kind: 'move',
                category: 'sprawl',
                targetPath: 'work/github',
                reason: 'dup suggestion',
              },
              // New AI-only retag suggestion on e3
              {
                entryId: 'e3',
                kind: 'retag',
                category: 'sprawl',
                proposedTags: ['infra', 'kubernetes', 'production'],
                reason: 'Group Kubernetes credentials under a consistent tag set.',
                confidence: 0.91,
              },
            ],
          } as T;
        },
        async *streamText() {
          yield '';
        },
      };

      const orchestrator = new AiOrchestrator({
        initialConfig: {
          enabled: true,
          tier1Provider: 'disabled',
          tier2Provider: 'local-runtime',
        },
      });
      orchestrator.registerProvider(localProvider);

      const service = new TaxonomyService({
        getVaultBackend: () => backend,
        aiOrchestrator: orchestrator,
        now: () => FIXED_NOW,
      });

      const plan = await service.analyze('vault-main');
      expect(plan.aiStatus).toBe('used');
      expect(capturedCtx?.tier).toBe(2);
      expect(capturedCtx?.capability).toBe('classify_secret');
      expect(capturedCtx?.allowCloud).toBe(false);

      // Verify zero Tier-0 secrets leaked to AI provider
      expect(detectTier0Markers(capturedPayload)).toEqual([]);
      expect(capturedPayload).not.toContain('SuperSecretPassword!999');
      expect(capturedPayload).not.toContain('SUPER_SECRET_KEY_MATERIAL');
      expect(capturedPayload).not.toContain('JBSWY3DPEHPK3PXP');
      expect(capturedPayload).not.toContain('UltraSecretApiKeyValue');
      expect(capturedPayload).not.toContain('alice@example.com');

      // Non-duplicate AI op merged, duplicate op skipped
      const aiOps = plan.operations.filter((o) => o.source === 'ai');
      expect(aiOps).toHaveLength(1);
      expect(aiOps[0].entryId).toBe('e3');
      expect(aiOps[0].kind).toBe('retag');
      expect(aiOps[0].proposedTags).toEqual(['infra', 'kubernetes', 'production']);
    });

    it('surfaces CLOUD_CONFIRMATION_REQUIRED when Cloud Tier-2 is selected but unconfirmed', async () => {
      const { backend } = createInMemoryBackend(makeSampleEntries());
      const cloudProvider: AiProvider = {
        id: 'cloud-metadata',
        kind: 'cloud-metadata',
        locality: 'cloud',
        capabilities: ['classify_secret'],
        async isAvailable() {
          return true;
        },
        async embed() {
          return [];
        },
        async completeStructured() {
          throw new Error('Must not be called before confirmation');
        },
        async *streamText() {
          yield '';
        },
      };

      const orchestrator = new AiOrchestrator({
        initialConfig: {
          enabled: true,
          tier1Provider: 'disabled',
          tier2Provider: 'cloud-metadata',
          cloudMetadata: {
            enabled: true,
            confirmedCapabilities: [],
          },
        },
      });
      orchestrator.registerProvider(cloudProvider);

      const service = new TaxonomyService({
        getVaultBackend: () => backend,
        aiOrchestrator: orchestrator,
        now: () => FIXED_NOW,
      });

      const plan = await service.analyze('vault-main');
      expect(plan.aiStatus).toBe('cloud_confirmation_required');
      expect(plan.aiErrorCode).toBe('CLOUD_CONFIRMATION_REQUIRED');
      expect(plan.cloudActive).toBe(true);
      // Deterministic operations are still returned!
      expect(plan.summary.deterministic).toBeGreaterThanOrEqual(3);
    });
  });

  describe('applyRefactor, rollbackRefactor & ai-index.age sync', () => {
    it('applies atomically, commits once to VCS, stores non-secret receipt, syncs ai-index.age, and rolls back cleanly', async () => {
      const { backend, entries } = createInMemoryBackend(makeSampleEntries(), {
        idChangesOnMove: true,
      });
      const { adapter, commits } = createMockVcsAdapter('jj');
      const indexFilePath = path.join(tmpDir, AI_INDEX_FILENAME);
      const receiptFilePath = path.join(tmpDir, 'receipts.json');
      const cryptoProvider = createFakeCryptoProvider();

      const indexManager = new SemanticIndexManager({
        getCryptoProvider: () => cryptoProvider,
        getIndexFilePath: () => indexFilePath,
        getRecipients: () => [{ id: 'age1testrecipient', kind: 'age' }],
      });

      // Seed initial ai-index.age before refactor
      const initialIndexEntries = Array.from(entries.values()).map((e) => ({
        id: e.id,
        path: e.path,
        type: e.type,
        tags: e.tags,
      }));
      await indexManager.rebuildForVault('vault-main', initialIndexEntries, deterministicEmbed);

      const service = new TaxonomyService({
        getVaultBackend: () => backend,
        getVaultRepoPath: () => tmpDir,
        getVcsAdapter: () => adapter,
        semanticIndexManager: indexManager,
        embedFn: deterministicEmbed,
        getReceiptFilePath: () => receiptFilePath,
        getCommitId: async () => `commit-${commits.length}`,
        now: () => FIXED_NOW,
      });

      const selectedOps: TaxonomyOperation[] = [
        {
          id: 'op-move-e1',
          entryId: 'e1',
          sourcePath: 'Work/github',
          kind: 'move',
          category: 'sprawl',
          source: 'deterministic',
          reason: 'Normalize folder casing',
          targetPath: 'work/github',
          currentTags: ['dev'],
        },
        {
          id: 'op-archive-e2',
          entryId: 'e2',
          sourcePath: 'work/github-old',
          kind: 'archive',
          category: 'stale',
          source: 'deterministic',
          reason: 'Archive stale entry',
          targetPath: 'archive/work/github-old',
          currentTags: ['legacy'],
          proposedTags: ['legacy', 'stale'],
        },
        {
          id: 'op-retag-e3',
          entryId: 'e3',
          sourcePath: 'work/infra/prod/k8s/cluster-admin',
          kind: 'retag',
          category: 'sprawl',
          source: 'ai',
          reason: 'Standardize tags',
          currentTags: ['infra'],
          proposedTags: ['infra', 'k8s'],
        },
      ];

      const receipt = await service.applyRefactor('vault-main', selectedOps);
      expect(receipt.operationCount).toBe(3);
      expect(receipt.vcsKind).toBe('jj');
      expect(receipt.commitId).toBe('commit-1');
      expect(receipt.indexSynced).toBe(true);
      expect(commits).toHaveLength(1);
      expect(commits[0].message).toContain(receipt.refactorId);

      // Verify vault state after apply
      const pathsAfterApply = Array.from(entries.values())
        .map((e) => e.path)
        .sort();
      expect(pathsAfterApply).toEqual([
        'archive/work/github-old',
        'archive/old-bank',
        'work/github',
        'work/infra/prod/k8s/cluster-admin',
      ].sort());
      const archivedE2 = Array.from(entries.values()).find(
        (e) => e.path === 'archive/work/github-old'
      )!;
      expect(archivedE2.tags).toEqual(['legacy', 'stale']);
      const retaggedE3 = entries.get('e3')!;
      expect(retaggedE3.tags).toEqual(['infra', 'k8s']);

      // Verify receipt on disk contains ZERO secret values / passwords / bodies
      const receiptRaw = await fs.readFile(receiptFilePath, 'utf8');
      expect(detectTier0Markers(receiptRaw)).toEqual([]);
      expect(receiptRaw).not.toContain('SuperSecretPassword!999');
      expect(receiptRaw).not.toContain('OldGitHubPassword!888');
      expect(receiptRaw).not.toContain('K8sBearerTokenSecret!777');
      expect(receiptRaw).not.toContain('SUPER_SECRET_KEY_MATERIAL');

      // Verify ai-index.age persisted and reflects post-apply state
      const cipherAfterApply = await fs.readFile(indexFilePath);
      const plainAfterApply = Buffer.from(
        await cryptoProvider.decrypt(new Uint8Array(cipherAfterApply), {
          id: 'test-id',
          label: 'Test',
          provider: 'age',
        }, {})
      ).toString('utf8');
      expect(plainAfterApply).toContain('archive/work/github-old');
      expect(plainAfterApply).toContain('work/github');
      expect(plainAfterApply).toContain('k8s');

      // Verify getLastRefactor returns the active receipt
      const lastBeforeRollback = await service.getLastRefactor('vault-main');
      expect(lastBeforeRollback?.refactorId).toBe(receipt.refactorId);

      // Rollback refactor
      const rollbackResult = await service.rollbackRefactor('vault-main', receipt.refactorId);
      expect(rollbackResult.ok).toBe(true);
      expect(rollbackResult.revertedCount).toBe(3);
      expect(rollbackResult.indexSynced).toBe(true);
      expect(commits).toHaveLength(2);
      expect(commits[1].message).toContain('rollback');

      // Verify vault state matches pre-refactor state (including secret preservation & original tags)
      const pathsAfterRollback = Array.from(entries.values())
        .map((e) => e.path)
        .sort();
      expect(pathsAfterRollback).toEqual([
        'Work/github',
        'archive/old-bank',
        'work/github-old',
        'work/infra/prod/k8s/cluster-admin',
      ]);
      const restoredE1 = Array.from(entries.values()).find((e) => e.path === 'Work/github')!;
      expect(restoredE1.secret).toBe('SuperSecretPassword!999');
      expect(restoredE1.tags).toEqual(['dev']);
      const restoredE2 = Array.from(entries.values()).find((e) => e.path === 'work/github-old')!;
      expect(restoredE2.secret).toBe('OldGitHubPassword!888');
      expect(restoredE2.tags).toEqual(['legacy']);
      const restoredE3 = entries.get('e3')!;
      expect(restoredE3.tags).toEqual(['infra']);

      // Verify ai-index.age matches pre-refactor state
      const cipherAfterRollback = await fs.readFile(indexFilePath);
      const plainAfterRollback = Buffer.from(
        await cryptoProvider.decrypt(new Uint8Array(cipherAfterRollback), {
          id: 'test-id',
          label: 'Test',
          provider: 'age',
        }, {})
      ).toString('utf8');
      expect(plainAfterRollback).toContain('Work/github');
      expect(plainAfterRollback).toContain('work/github-old');
      expect(plainAfterRollback).not.toContain('archive/work/github-old');

      // getLastRefactor is now null
      expect(await service.getLastRefactor('vault-main')).toBeNull();
    });

    it('rolls back partial writes atomically when an intermediate operation fails', async () => {
      const { backend, entries } = createInMemoryBackend(makeSampleEntries(), {
        failOnMovePath: 'archive/work/github-old',
      });
      const { adapter, commits } = createMockVcsAdapter('git');

      const service = new TaxonomyService({
        getVaultBackend: () => backend,
        getVaultRepoPath: () => tmpDir,
        getVcsAdapter: () => adapter,
        now: () => FIXED_NOW,
      });

      await expect(
        service.applyRefactor('vault-main', [
          {
            id: 'op-1',
            entryId: 'e1',
            sourcePath: 'Work/github',
            kind: 'move',
            category: 'sprawl',
            source: 'deterministic',
            reason: 'Normalize casing',
            targetPath: 'work/github',
            currentTags: ['dev'],
          },
          {
            id: 'op-2',
            entryId: 'e2',
            sourcePath: 'work/github-old',
            kind: 'archive',
            category: 'stale',
            source: 'deterministic',
            reason: 'This move fails',
            targetPath: 'archive/work/github-old',
            currentTags: ['legacy'],
            proposedTags: ['legacy', 'stale'],
          },
        ])
      ).rejects.toThrow(/atomically rolled back/i);

      // Entry 1 must have been rolled back to its original path and secret
      expect(entries.get('e1')?.path).toBe('Work/github');
      expect(entries.get('e1')?.secret).toBe('SuperSecretPassword!999');
      expect(entries.get('e2')?.path).toBe('work/github-old');
      // Zero commits recorded and zero receipts stored
      expect(commits).toHaveLength(0);
      expect(await service.getLastRefactor('vault-main')).toBeNull();
    });

    it('rejects unsafe targetPath values before mutating the vault', async () => {
      expect(() => validateTaxonomyTargetPath('../escape')).toThrow();
      expect(() => validateTaxonomyTargetPath('/leading')).toThrow();
      expect(() => validateTaxonomyTargetPath('trailing/')).toThrow();
      expect(() => validateTaxonomyTargetPath('bad\\slash')).toThrow();
      expect(() => validateTaxonomyTargetPath('')).toThrow();
      expect(validateTaxonomyTargetPath('work/github')).toBe('work/github');
    });

    it('skips decrypting entries by default on gopass vaults', async () => {
      const getSpy = vi.fn().mockRejectedValue(new Error('Should not decrypt'));
      const gopassBackend: any = {
        id: 'default',
        kind: 'gopass',
        list: vi.fn().mockResolvedValue([
          { id: 'Work/github', path: 'Work/github', type: 'login', tags: [], updatedAt: Date.now() - 200 * 86400_000 },
          { id: 'work/github', path: 'work/github', type: 'login', tags: [], updatedAt: Date.now() },
        ]),
        get: getSpy,
      };
      const svc = new TaxonomyService({
        getVaultBackend: () => gopassBackend,
      });

      const plan = await svc.analyze('default');
      expect(getSpy).not.toHaveBeenCalled();
      expect(plan.entryCount).toBe(2);
    });

    it('aborts decryption loop immediately on PIN cancellation', async () => {
      const getSpy = vi.fn().mockRejectedValue(new Error('Operation cancelled (83886179)'));
      const ageBackend: any = {
        id: 'age-main',
        kind: 'void-native',
        list: vi.fn().mockResolvedValue([
          { id: 'a', path: 'a', type: 'login', tags: [], updatedAt: Date.now() },
          { id: 'b', path: 'b', type: 'login', tags: [], updatedAt: Date.now() },
          { id: 'c', path: 'c', type: 'login', tags: [], updatedAt: Date.now() },
        ]),
        get: getSpy,
      };
      const svc = new TaxonomyService({
        getVaultBackend: () => ageBackend,
      });

      const plan = await svc.analyze('age-main');
      expect(getSpy).toHaveBeenCalledTimes(1);
      expect(plan.entryCount).toBe(3);
    });
  });
});
