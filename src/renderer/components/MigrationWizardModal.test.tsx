import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import MigrationWizardModal from './MigrationWizardModal';
import type {
  MigrationPreflightSummary,
  MigrationRunIpcResponse,
  VaultDescriptor,
} from '../../main/core/types';

const sourceVault: VaultDescriptor = {
  id: 'default',
  alias: 'root',
  kind: 'gopass',
  supportsEncryptedIndex: false,
  supportsNativePQ: false,
  isDefault: true,
  path: '/home/user/.password-store',
};

const targetVault: VaultDescriptor = {
  id: 'root-pq',
  alias: 'root-pq',
  kind: 'void-native',
  supportsEncryptedIndex: true,
  supportsNativePQ: true,
  vcs: 'jj',
  path: '/home/user/vaults/root-pq',
};

const failingPreflight: MigrationPreflightSummary = {
  ok: false,
  sourceEntryCount: 12,
  sourceBinaryCount: 2,
  recipientCount: 1,
  hasBackupRecipient: false,
  hasPqRecipient: true,
  targetPathEmpty: true,
  recommendFreshRepo: true,
  hndlExplanation: 'HNDL explanation',
  checks: [
    {
      id: 'backup-recipient',
      severity: 'fail',
      message: 'Single-recipient lockout risk: add a second backup/recovery recipient or confirm backup.',
    },
  ],
  warnings: [],
  blockers: ['Single-recipient lockout risk.'],
};

const passingPreflight: MigrationPreflightSummary = {
  ...failingPreflight,
  ok: true,
  recipientCount: 2,
  hasBackupRecipient: true,
  checks: [
    {
      id: 'backup-recipient',
      severity: 'pass',
      message: '2 recipients configured for recovery redundancy.',
    },
    {
      id: 'pq-readiness',
      severity: 'pass',
      message: 'Hybrid post-quantum recipient (age1pq1...) detected.',
    },
  ],
  blockers: [],
};

const successRunResponse: MigrationRunIpcResponse = {
  result: {
    ok: true,
    totalEntries: 12,
    migratedEntries: 12,
    binaryEntries: 2,
    verifiedParity: true,
    mismatches: [],
    cancelled: false,
    sourceDigest: 'a'.repeat(64),
    targetDigest: 'a'.repeat(64),
    errors: [],
  },
  targetVault,
};

describe('MigrationWizardModal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.vault = {
      copyField: vi.fn(),
      getVcsCapabilities: vi.fn().mockResolvedValue({
        jjInstalled: true,
        defaultVcs: 'jj',
        ageAvailable: true,
        ageSupportsPQ: true,
        gopassAvailable: true,
        gpgAvailable: true,
        plugins: [],
      }),
      runMigrationPreflight: vi.fn().mockResolvedValue(passingPreflight),
      runMigration: vi.fn().mockResolvedValue(successRunResponse),
      cancelMigration: vi.fn().mockResolvedValue(true),
      onMigrationProgress: vi.fn().mockReturnValue(vi.fn()),
      setDefaultVault: vi.fn().mockResolvedValue(undefined),
    };
  });

  it('shows HNDL fresh-repo explanation, enforces pre-flight backup recipient gate, and displays parity summary', async () => {
    const onComplete = vi.fn().mockResolvedValue(undefined);
    vi.mocked(window.vault!.runMigrationPreflight!)
      .mockResolvedValueOnce(failingPreflight)
      .mockResolvedValueOnce(passingPreflight);

    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
        onComplete={onComplete}
      />
    );

    // Step 1: HNDL explanation visible
    expect(screen.getByTestId('hndl-explanation')).toHaveTextContent(/Harvest-Now-Decrypt-Later/i);
    expect(screen.getByLabelText('New Vault Alias')).toHaveValue('root-pq');

    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 2: Single recipient blocked by pre-flight
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: { value: 'age1pq1primary0000000000000000000000000000000000000000000' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Pre-flight Check' }));

    expect(await screen.findByTestId('preflight-status-badge')).toHaveTextContent('Action Required');
    expect(screen.getByRole('button', { name: 'Start Migration' })).toBeDisabled();

    // Add second recipient and re-run pre-flight
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value:
          'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Pre-flight Check' }));

    expect(await screen.findByTestId('preflight-status-badge')).toHaveTextContent('Ready to Migrate');
    expect(screen.getByRole('button', { name: 'Start Migration' })).toBeEnabled();

    // Run migration -> Step 4 Summary
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    expect(await screen.findByTestId('parity-verified-badge')).toHaveTextContent(
      /SHA-256 Parity Verified — 12 \/ 12 entries migrated \(2 binary\)/i
    );
    expect(screen.getByText(/preserved as/i)).toHaveTextContent(/read-only/i);

    fireEvent.click(screen.getByRole('button', { name: 'Switch Default Vault' }));
    await waitFor(() => {
      expect(window.vault?.setDefaultVault).toHaveBeenCalledWith('root-pq');
      expect(onComplete).toHaveBeenCalledWith('root-pq', true);
    });
  });

  it('keeps original GPG vault untouched on cancellation', async () => {
    vi.mocked(window.vault!.runMigration!).mockResolvedValueOnce({
      result: {
        ok: false,
        totalEntries: 5,
        migratedEntries: 2,
        binaryEntries: 0,
        verifiedParity: false,
        mismatches: [],
        cancelled: true,
        sourceDigest: '',
        targetDigest: '',
        errors: [],
      },
    });

    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value:
          'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Pre-flight Check' }));
    await screen.findByTestId('preflight-status-badge');

    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));
    expect(await screen.findByTestId('migration-summary-step')).toHaveTextContent(
      /Migration was cancelled\. Your original GPG vault was left completely untouched\./i
    );
    expect(screen.queryByRole('button', { name: 'Switch Default Vault' })).not.toBeInTheDocument();
  });

  it('splits recipient lines strictly on newlines and deduplicates repeated entries', async () => {
    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: [
          '# recovery key, offline safe',
          'age1pq1primary0000000000000000000000000000000000000000000',
          'age1pq1primary0000000000000000000000000000000000000000000',
        ].join('\n'),
      },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Run Pre-flight Check' }));

    await waitFor(() => {
      expect(window.vault?.runMigrationPreflight).toHaveBeenCalledWith(
        expect.objectContaining({
          recipients: ['age1pq1primary0000000000000000000000000000000000000000000'],
        })
      );
    });
  });
});
