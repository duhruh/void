import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import VaultCleanupModal from './VaultCleanupModal';
import type { RefactorReceipt, TaxonomyPlan } from '../../main/core/ai/taxonomyService';

function createMockPlan(overrides: Partial<TaxonomyPlan> = {}): TaxonomyPlan {
  return {
    vaultId: 'vault-main',
    generatedAt: Date.UTC(2026, 11, 24),
    entryCount: 4,
    aiStatus: 'disabled',
    cloudActive: false,
    operations: [
      {
        id: 'op-dup-1',
        entryId: 'e2',
        sourcePath: 'work/github-old',
        kind: 'retag',
        category: 'duplicate',
        source: 'deterministic',
        reason: 'Shares hostname "github.com" with "Work/github".',
        currentTags: ['legacy'],
        proposedTags: ['duplicate-candidate', 'legacy'],
      },
      {
        id: 'op-stale-1',
        entryId: 'e2',
        sourcePath: 'work/github-old',
        kind: 'archive',
        category: 'stale',
        source: 'deterministic',
        reason: 'Last updated 210 days ago.',
        targetPath: 'archive/work/github-old',
        currentTags: ['legacy'],
        proposedTags: ['legacy', 'stale'],
      },
      {
        id: 'op-sprawl-1',
        entryId: 'e1',
        sourcePath: 'Work/github',
        kind: 'move',
        category: 'sprawl',
        source: 'deterministic',
        reason: 'Inconsistent folder casing ("Work" → "work").',
        targetPath: 'work/github',
        currentTags: ['dev'],
      },
    ],
    summary: {
      total: 3,
      duplicate: 1,
      stale: 1,
      sprawl: 1,
      deterministic: 3,
      ai: 0,
    },
    ...overrides,
  };
}

function createMockReceipt(): RefactorReceipt {
  return {
    refactorId: 'ref-abc123',
    vaultId: 'vault-main',
    vcsKind: 'jj',
    commitId: 'deadbeef12345678',
    commitMessage: 'refactor(vault): cleanup 2 entries [ref-abc123]',
    appliedAt: Date.UTC(2026, 11, 24),
    operationCount: 2,
    operations: [],
    inverseOperations: [],
    indexSynced: true,
  };
}

describe('VaultCleanupModal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (window as any).ai = {
      taxonomyAnalyze: vi.fn().mockResolvedValue(createMockPlan()),
      taxonomyApply: vi.fn().mockResolvedValue(createMockReceipt()),
      taxonomyRollback: vi.fn().mockResolvedValue({
        ok: true,
        refactorId: 'ref-abc123',
        vaultId: 'vault-main',
        revertedCount: 2,
        vcsKind: 'jj',
        indexSynced: true,
        rolledBackAt: Date.UTC(2026, 11, 24),
      }),
      taxonomyGetLastRefactor: vi.fn().mockResolvedValue(null),
      confirmCloudCapability: vi.fn().mockResolvedValue({}),
    };
  });

  it('renders dry-run suggestions, filters by category chips, allows toggling and inline edits, and applies refactor', async () => {
    const onApplied = vi.fn();
    render(
      <VaultCleanupModal
        open
        onClose={vi.fn()}
        vaultId="vault-main"
        vaultAlias="Main Vault"
        onApplied={onApplied}
      />
    );

    // Must NOT auto-scan before user clicks
    expect(screen.getByTestId('vault-cleanup-intro')).toBeTruthy();
    expect(window.ai!.taxonomyAnalyze).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('vault-cleanup-start-scan-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('taxonomy-op-op-sprawl-1')).toBeTruthy();
    });

    // Filter to Duplicates only
    fireEvent.click(screen.getByTestId('filter-chip-duplicate'));
    expect(screen.getByTestId('taxonomy-op-op-dup-1')).toBeTruthy();
    expect(screen.queryByTestId('taxonomy-op-op-sprawl-1')).toBeNull();

    // Back to All
    fireEvent.click(screen.getByTestId('filter-chip-all'));
    expect(screen.getByTestId('taxonomy-op-op-sprawl-1')).toBeTruthy();

    // Uncheck stale op
    const staleCheckbox = screen
      .getByTestId('taxonomy-op-op-stale-1')
      .querySelector('input[type="checkbox"]') as HTMLInputElement;
    fireEvent.click(staleCheckbox);
    expect(staleCheckbox.checked).toBe(false);

    // Inline-edit target path on sprawl op
    const targetInput = screen.getByLabelText('Target path for Work/github') as HTMLInputElement;
    fireEvent.change(targetInput, { target: { value: 'engineering/github' } });

    // Inline-edit proposed tags on dup op
    const tagsInput = within(screen.getByTestId('taxonomy-op-op-dup-1')).getByLabelText(
      'Proposed tags for work/github-old'
    ) as HTMLInputElement;
    fireEvent.change(tagsInput, { target: { value: 'duplicate-candidate, review' } });

    // Apply Refactor
    fireEvent.click(screen.getByRole('button', { name: 'Apply Refactor' }));

    await waitFor(() => {
      expect(window.ai!.taxonomyApply).toHaveBeenCalledTimes(1);
    });

    const [calledVaultId, calledOps] = vi.mocked(window.ai!.taxonomyApply!).mock.calls[0];
    expect(calledVaultId).toBe('vault-main');
    expect(calledOps).toHaveLength(2);
    expect(calledOps.find((o) => o.id === 'op-sprawl-1')?.targetPath).toBe('engineering/github');
    expect(calledOps.find((o) => o.id === 'op-dup-1')?.proposedTags).toEqual([
      'duplicate-candidate',
      'review',
    ]);
    expect(onApplied).toHaveBeenCalledTimes(1);

    // Post-apply Undo Refactor banner appears
    await waitFor(() => {
      expect(screen.getByTestId('undo-refactor-banner')).toBeTruthy();
    });
  });

  it('shows Undo Refactor banner for an existing receipt and triggers rollback', async () => {
    vi.mocked(window.ai!.taxonomyGetLastRefactor!).mockResolvedValue(createMockReceipt());

    render(
      <VaultCleanupModal open onClose={vi.fn()} vaultId="vault-main" vaultAlias="Main Vault" />
    );

    await waitFor(() => {
      expect(screen.getByTestId('undo-refactor-banner')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Undo Refactor' }));

    await waitFor(() => {
      expect(window.ai!.taxonomyRollback).toHaveBeenCalledWith('vault-main', 'ref-abc123');
    });
  });

  it('shows CloudLocalityBadge and opens CloudCapabilityConfirmModal when Cloud Tier-2 requires confirmation', async () => {
    vi.mocked(window.ai!.taxonomyAnalyze!).mockResolvedValue(
      createMockPlan({
        cloudActive: true,
        aiStatus: 'cloud_confirmation_required',
        aiErrorCode: 'CLOUD_CONFIRMATION_REQUIRED',
      })
    );

    render(
      <VaultCleanupModal open onClose={vi.fn()} vaultId="vault-main" vaultAlias="Main Vault" />
    );

    fireEvent.click(screen.getByTestId('vault-cleanup-start-scan-btn'));

    await waitFor(() => {
      expect(screen.getByTestId('cloud-locality-badge')).toBeTruthy();
      expect(screen.getByTestId('cloud-confirmation-required-banner')).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: 'Enable Cloud Suggestions' }));

    await waitFor(() => {
      expect(screen.getByTestId('cloud-capability-confirm-modal')).toBeTruthy();
    });
  });
});
