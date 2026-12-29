import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import MigrationWizardModal from './MigrationWizardModal';
import type {
  MigrationPreflightSummary,
  MigrationRunIpcResponse,
  VaultDescriptor,
  YubiKeyProvisionEvent,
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
  recipientCount: 3,
  hasBackupRecipient: true,
  checks: [
    {
      id: 'backup-recipient',
      severity: 'pass',
      message: '3 recipients configured for recovery redundancy.',
    },
    {
      id: 'pq-readiness',
      severity: 'pass',
      message: 'All recipients are hybrid post-quantum.',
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
  let emitProvisionEvent: ((ev: YubiKeyProvisionEvent) => void) | null = null;

  beforeEach(() => {
    vi.clearAllMocks();
    emitProvisionEvent = null;
    window.vault = {
      copyField: vi.fn(),
      getVcsCapabilities: vi.fn().mockResolvedValue({
        jjInstalled: true,
        defaultVcs: 'jj',
        ageAvailable: true,
        ageVersion: '1.4.0',
        ageSupportsPQ: true,
        gopassAvailable: true,
        gpgAvailable: true,
        plugins: [
          {
            name: 'yubikey',
            binary: 'age-plugin-yubikey',
            available: true,
            recipientPrefix: 'age1yubikey1',
            setupGuide: 'Install age-plugin-yubikey',
            platformSupported: true,
          },
        ],
      }),
      listYubiKeySlots: vi.fn().mockResolvedValue({
        available: true,
        connected: true,
        slots: [],
      }),
      useExistingYubiKeySlot: vi.fn(),
      startYubiKeyProvision: vi.fn().mockResolvedValue({ ok: true }),
      respondYubiKeyProvision: vi.fn().mockResolvedValue(true),
      cancelYubiKeyProvision: vi.fn().mockResolvedValue(true),
      onYubiKeyProvisionEvent: vi.fn((cb) => {
        emitProvisionEvent = cb;
        return () => {
          emitProvisionEvent = null;
        };
      }),
      launchYubiKeyTerminalFallback: vi.fn().mockResolvedValue({ ok: true, command: 'age-plugin-yubikey --generate' }),
      testUnlock: vi.fn().mockResolvedValue({ ok: true, testedPath: 'bank/chase' }),
      runMigrationPreflight: vi.fn().mockResolvedValue(passingPreflight),
      runMigration: vi.fn().mockResolvedValue(successRunResponse),
      cancelMigration: vi.fn().mockResolvedValue(true),
      onMigrationProgress: vi.fn().mockReturnValue(vi.fn()),
      setDefaultVault: vi.fn().mockResolvedValue(undefined),
    };
  });

  it('defaults to With YubiKey recommended mode and walks through USB #1, USB #2, same-drive warning, invisible PTY provisioning, and live unlock test', async () => {
    const onComplete = vi.fn().mockResolvedValue(undefined);
    window.vault!.generateAgePqKey = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        kind: 'primary',
        recipient: 'age1pq1usbprimary0000000000000000000000000000000000000000',
        fileName: 'root-pq-primary.agekey',
        fileToken: 'tok-usb1',
        locationKey: 'drive-e-hash',
      })
      .mockResolvedValueOnce({
        ok: true,
        kind: 'recovery',
        recipient: 'age1pq1usbrecovery000000000000000000000000000000000000000',
        fileName: 'root-pq-offline-recovery.agekey.txt',
        locationKey: 'drive-e-hash', // Same drive triggers gentle nudge
      });

    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
        onComplete={onComplete}
      />
    );

    // Step 1: With YubiKey selected by default, safety & HNDL explainers visible
    expect(screen.getByTestId('setup-mode-yubikey')).toHaveAttribute('aria-pressed', 'true');
    expect(screen.getByTestId('migration-safety-explainer')).toHaveTextContent(/never deleted or overwritten/i);
    expect(screen.getByTestId('hndl-explanation')).toHaveTextContent(/Harvest-Now-Decrypt-Later/i);

    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // Step 2: USB #1 Primary PQ
    fireEvent.click(screen.getByRole('button', { name: 'Generate Primary PQ Key on USB #1' }));
    expect(await screen.findByTestId('attached-identity-chip')).toHaveTextContent('root-pq-primary.agekey');

    // USB #2 Recovery PQ (same locationKey -> amber warning)
    fireEvent.click(screen.getByRole('button', { name: 'Generate Recovery Key on USB #2' }));
    expect(await screen.findByTestId('same-usb-warning')).toHaveTextContent(/same drive\/folder as USB #1/i);

    // Start in-app invisible PTY provisioning for YubiKey
    fireEvent.click(screen.getByRole('button', { name: 'Set Up YubiKey PQ Key' }));
    expect(window.vault?.startYubiKeyProvision).toHaveBeenCalled();

    // Emit PIN prompt
    act(() => {
      emitProvisionEvent?.({
        type: 'prompt-pin',
        message: 'Enter PIN for YubiKey (default is 123456):',
        mentionsDefaultPin: true,
      });
    });
    const pinInput = await screen.findByLabelText('YubiKey PIV PIN');
    expect(screen.getAllByText(/123456/).length).toBeGreaterThanOrEqual(1);
    fireEvent.change(pinInput, { target: { value: '654321' } });
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }));
    await waitFor(() => {
      expect(window.vault?.respondYubiKeyProvision).toHaveBeenCalledWith('654321');
    });
    expect(await screen.findByTestId('yubikey-provision-progress')).toHaveTextContent(
      'PIV PIN submitted'
    );

    // Emit touch prompt then completed event
    act(() => {
      emitProvisionEvent?.({ type: 'prompt-touch', message: 'Touch the gold contact on your YubiKey now…' });
    });
    expect(await screen.findByText(/Touch the gold contact on your YubiKey/i)).toBeInTheDocument();

    act(() => {
      emitProvisionEvent?.({
        type: 'completed',
        message: 'YubiKey PQ key created and connected!',
        recipient: 'age1tagpq1yubikey0000000000000000000000000000000000000000',
        fileName: 'yubikey-1234-slot-2.agekey',
        fileToken: 'tok-yk-stub',
      });
    });
    expect(await screen.findByTestId('yubikey-connected-chip')).toHaveTextContent('Connected');

    // Auto pre-flight should pass and enable Start Migration
    expect(await screen.findByTestId('preflight-status-badge')).toHaveTextContent('Ready to Migrate');
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    await waitFor(() => {
      expect(window.vault?.runMigration).toHaveBeenCalledWith(
        expect.objectContaining({
          identityFileToken: 'tok-usb1',
          postMigrationIdentityFileToken: 'tok-yk-stub',
          writeReadme: true,
          overwriteReadme: true,
        })
      );
    });

    // Step 4: Parity badge + Live YubiKey Unlock test + USB eject checklist
    expect(await screen.findByTestId('parity-verified-badge')).toHaveTextContent(/12 \/ 12 entries migrated/i);
    expect(screen.getByTestId('usb-eject-checklist')).toHaveTextContent(/USB Drive #1/i);
    expect(screen.getByTestId('usb-eject-checklist')).toHaveTextContent(/USB Drive #2/i);

    fireEvent.click(screen.getByRole('button', { name: 'Test YubiKey Unlock' }));
    expect(await screen.findByTestId('yubikey-unlock-verified-chip')).toHaveTextContent('YubiKey unlock verified!');
    expect(window.vault?.testUnlock).toHaveBeenCalledWith('root-pq');

    fireEvent.click(screen.getByRole('button', { name: 'Switch Default Vault' }));
    await waitFor(() => {
      expect(window.vault?.setDefaultVault).toHaveBeenCalledWith('root-pq');
      expect(onComplete).toHaveBeenCalledWith('root-pq', true);
    });
  });

  it('shows post-migration README action card in Step 3 and invokes writeReadme', async () => {
    const getReadmeStatus = vi.fn().mockResolvedValue({
      exists: false,
      isVoidManaged: false,
      isNested: false,
      previewMarkdown: '# root-pq — Void Encrypted Vault',
    });
    const writeReadme = vi.fn().mockResolvedValue({
      ok: true,
      written: true,
      existedBefore: false,
      overwrote: false,
      skippedExisting: false,
      committed: true,
      isNested: false,
    });
    Object.assign(window.vault!, {
      getReadmeStatus,
      writeReadme,
      runMigrationPreflight: vi.fn().mockResolvedValue(passingPreflight),
      runMigration: vi.fn().mockResolvedValue(successRunResponse),
      generateAgePqKey: vi
        .fn()
        .mockResolvedValueOnce({
          ok: true,
          kind: 'primary',
          recipient: 'age1pq1primary0000000000000000000000000000000000000000000',
          fileName: 'primary.agekey',
          fileToken: 'tok-p',
        }),
    });

    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    // Opt out of README on Step 0 so we can write it post-migration on Step 3
    fireEvent.click(screen.getByTestId('migration-setup-readme-checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    fireEvent.click(await screen.findByRole('button', { name: 'Generate Primary PQ Key' }));
    await screen.findByTestId('attached-identity-chip');
    expect(await screen.findByTestId('preflight-status-badge')).toHaveTextContent('Ready to Migrate');
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    await waitFor(() => {
      expect(window.vault?.runMigration).toHaveBeenCalledTimes(1);
    });
    const callArg = vi.mocked(window.vault!.runMigration!).mock.calls[0][0];
    expect(callArg.writeReadme).toBeUndefined();
    expect(callArg.overwriteReadme).toBeUndefined();

    const writeBtn = await screen.findByTestId('migration-finish-readme-write-btn');
    fireEvent.click(writeBtn);

    await waitFor(() => {
      expect(writeReadme).toHaveBeenCalledWith({
        vaultId: 'root-pq',
        overwrite: false,
        commit: true,
        syncAfter: false,
      });
    });
  });

  it('offers one-click Use Existing YubiKey PQ Key when a PQ slot is detected, and Terminal fallback only on error', async () => {
    vi.mocked(window.vault!.listYubiKeySlots!).mockResolvedValueOnce({
      available: true,
      connected: true,
      slots: [
        {
          serial: '12345678',
          slot: '2',
          name: 'Void PQ',
          recipient: 'age1tagpq1existing000000000000000000000000000000000000000',
          isPostQuantum: true,
          pinPolicy: 'once',
          touchPolicy: 'always',
        },
      ],
    });
    vi.mocked(window.vault!.useExistingYubiKeySlot!).mockResolvedValueOnce({
      ok: true,
      recipient: 'age1tagpq1existing000000000000000000000000000000000000000',
      fileName: 'yubikey-12345678-slot-2.agekey',
      fileToken: 'tok-existing-yk',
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

    // Terminal fallback button is NOT shown initially
    expect(screen.queryByRole('button', { name: /Run in Terminal instead/i })).not.toBeInTheDocument();

    const useExistingBtn = await screen.findByRole('button', { name: 'Use Existing YubiKey PQ Key' });
    fireEvent.click(useExistingBtn);
    expect(await screen.findByTestId('yubikey-connected-chip')).toBeInTheDocument();
  });

  it('shows Terminal fallback button only after an in-app provisioning error', async () => {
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

    fireEvent.click(screen.getByRole('button', { name: 'Set Up YubiKey PQ Key' }));
    act(() => {
      emitProvisionEvent?.({
        type: 'error',
        message: 'Custom PIV management key is not supported.',
        fallbackCommand: 'age-plugin-yubikey --generate --type tagpq',
      });
    });

    const fallbackBtn = await screen.findByRole('button', { name: /Run in Terminal instead/i });
    fireEvent.click(fallbackBtn);
    await waitFor(() => {
      expect(window.vault?.launchYubiKeyTerminalFallback).toHaveBeenCalled();
    });
  });

  it('supports Without YubiKey software mode and Advanced raw recipients drawer', async () => {
    window.vault!.generateAgePqKey = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        kind: 'primary',
        recipient: 'age1pq1softprimary000000000000000000000000000000000000000',
        fileName: 'root-pq-primary.agekey',
        fileToken: 'tok-soft-1',
      })
      .mockResolvedValueOnce({
        ok: true,
        kind: 'recovery',
        recipient: 'age1pq1softrecovery00000000000000000000000000000000000000',
        fileName: 'root-pq-offline-recovery.agekey.txt',
      });

    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    expect(screen.getByTestId('setup-mode-software')).toHaveAttribute('aria-pressed', 'true');

    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));

    // YubiKey card is hidden in software mode
    expect(screen.queryByTestId('step-card-yubikey')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Generate Primary PQ Key' }));
    expect(await screen.findByTestId('attached-identity-chip')).toHaveTextContent('root-pq-primary.agekey');

    fireEvent.click(screen.getByRole('button', { name: 'Generate Offline Recovery Key' }));
    expect(await screen.findByTestId('preflight-status-badge')).toHaveTextContent('Ready to Migrate');

    // Expand Advanced drawer and confirm raw recipients text is populated
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    expect(screen.getByLabelText(/Target age Recipients/i)).toHaveValue(
      'age1pq1softprimary000000000000000000000000000000000000000 # Primary PQ key\nage1pq1softrecovery00000000000000000000000000000000000000 # Offline recovery key'
    );

    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));
    await waitFor(() => {
      expect(window.vault?.runMigration).toHaveBeenCalledWith(
        expect.objectContaining({
          identityFileToken: 'tok-soft-1',
        })
      );
      const callArg = vi.mocked(window.vault!.runMigration!).mock.calls[0][0];
      expect(callArg.postMigrationIdentityFileToken).toBeUndefined();
    });
    expect(await screen.findByTestId('parity-verified-badge')).toBeInTheDocument();
  });

  it('re-checks capabilities via Refresh button and window focus when age is missing, and renders inline install in pre-flight', async () => {
    window.security = {
      getPostureAudit: vi.fn(),
      installTool: vi.fn().mockResolvedValue({ ok: true, toolId: 'age', message: 'Installed age.' }),
    };
    const missingCaps = {
      jjInstalled: true,
      defaultVcs: 'jj' as const,
      ageAvailable: false,
      ageSupportsPQ: false,
      gopassAvailable: true,
      gpgAvailable: true,
      plugins: [],
    };
    const readyCaps = {
      ...missingCaps,
      ageAvailable: true,
      ageVersion: '1.4.0',
      ageSupportsPQ: true,
    };

    vi.mocked(window.vault!.getVcsCapabilities!)
      .mockResolvedValueOnce(missingCaps)
      .mockResolvedValueOnce(missingCaps)
      .mockResolvedValueOnce(readyCaps);
    vi.mocked(window.vault!.runMigrationPreflight!).mockResolvedValueOnce({
      ...failingPreflight,
      ok: false,
      checks: [
        {
          id: 'age-binary',
          severity: 'fail',
          message: 'The age CLI binary is not installed.',
          actionToolId: 'age',
        },
      ],
      blockers: ['The age CLI binary is not installed.'],
    });

    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    expect(await screen.findByText(/age v1\.4\+ is required/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => {
      expect(window.vault?.getVcsCapabilities).toHaveBeenCalledTimes(2);
    });
    fireEvent(window, new Event('focus'));
    await waitFor(() => {
      expect(window.vault?.getVcsCapabilities).toHaveBeenCalledTimes(3);
    });

    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: { value: 'age1pq1primary0000000000000000000000000000000000000000000' },
    });

    const preflightChecks = await screen.findByTestId('preflight-checks');
    fireEvent.click(within(preflightChecks).getByRole('button', { name: /Install age|Upgrade age/i }));
    await waitFor(() => {
      expect(window.security?.installTool).toHaveBeenCalledWith('age');
    });
  });

  it('shows Fast-Track card for decPolicy=on, enforces Admin PIN, passes auto-cache to runMigration, and shows restored badge', async () => {
    vi.mocked(window.vault!.runMigrationPreflight!).mockResolvedValue({
      ...passingPreflight,
      sourceEntryCount: 120,
      sourceFolders: ['personal', 'work'],
      sourceTouchAssessment: {
        hardwareCardDetected: true,
        decPolicy: 'on',
        ykmanAvailable: true,
        entryCount: 120,
        estimatedTapsDirect: 120,
        estimatedTapsAccelerated: 4,
        canAutoCache: true,
        isHardwareFixed: false,
        recommendedStrategy: 'auto-cache',
        summary: 'Fast-Track recommended',
      },
    });
    vi.mocked(window.vault!.runMigration!).mockResolvedValueOnce({
      ...successRunResponse,
      result: {
        ...successRunResponse.result,
        totalEntries: 120,
        migratedEntries: 120,
        touchPolicyChanged: true,
        touchPolicyRestored: true,
        usedStrategy: 'auto-cache',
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

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });

    const card = await screen.findByTestId('source-yubikey-acceleration-card');
    expect(card).toHaveTextContent(/120 entries/i);
    expect(card).toHaveTextContent(/~4 taps/i);

    const startBtn = screen.getByRole('button', { name: 'Start Migration' });
    expect(startBtn).toBeDisabled();

    const pinInput = screen.getByTestId('yubikey-admin-pin-input');
    fireEvent.change(pinInput, { target: { value: '1234' } });
    expect(startBtn).toBeDisabled();

    fireEvent.change(pinInput, { target: { value: '87654321' } });
    await waitFor(() => expect(startBtn).toBeEnabled());

    fireEvent.click(startBtn);
    await waitFor(() => {
      expect(window.vault?.runMigration).toHaveBeenCalledWith(
        expect.objectContaining({
          touchStrategy: 'auto-cache',
          yubikeyAdminPin: '87654321',
        })
      );
    });

    expect(await screen.findByTestId('yubikey-touch-restored-badge')).toHaveTextContent(
      /restored to on/i
    );
  });

  it('shows backup-key and incremental folder batch options when decPolicy=fixed', async () => {
    window.fileTokens = {
      selectFile: vi.fn().mockResolvedValue({ token: 'tok-gpg-backup', name: 'offline-subkey.gpg' }),
      readBase64: vi.fn(),
      release: vi.fn().mockResolvedValue(undefined),
    };
    vi.mocked(window.vault!.runMigrationPreflight!).mockResolvedValue({
      ...passingPreflight,
      sourceEntryCount: 50,
      sourceFolders: ['finance', 'personal', 'work'],
      sourceTouchAssessment: {
        hardwareCardDetected: true,
        decPolicy: 'fixed',
        ykmanAvailable: true,
        entryCount: 50,
        estimatedTapsDirect: 50,
        estimatedTapsAccelerated: 0,
        canAutoCache: false,
        isHardwareFixed: true,
        recommendedStrategy: 'backup-key',
        summary: 'DEC is hardware-locked to fixed',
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

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });

    const card = await screen.findByTestId('source-yubikey-acceleration-card');
    expect(card).toHaveTextContent(/hardware-locked/i);

    const startBtn = screen.getByRole('button', { name: 'Start Migration' });
    expect(startBtn).toBeDisabled();

    fireEvent.click(screen.getByRole('button', { name: 'Attach Offline GPG Backup Key' }));
    expect(await screen.findByTestId('backup-gpg-key-chip')).toHaveTextContent('offline-subkey.gpg');
    await waitFor(() => expect(startBtn).toBeEnabled());

    // Switch to manual-tap to verify folder batch selector appears
    fireEvent.click(screen.getByLabelText(/Incremental Folder Batch/i));
    const folderBox = await screen.findByTestId('folder-batch-selector');
    expect(folderBox).toHaveTextContent('finance');
    expect(folderBox).toHaveTextContent('work');
    fireEvent.click(within(folderBox).getByLabelText('work'));

    fireEvent.click(startBtn);
    await waitFor(() => {
      expect(window.vault?.runMigration).toHaveBeenCalledWith(
        expect.objectContaining({
          touchStrategy: 'manual-tap',
          folderPrefixes: ['work'],
        })
      );
    });
  });

  it('shows cached-burst ready alert when decPolicy=cached', async () => {
    vi.mocked(window.vault!.runMigrationPreflight!).mockResolvedValue({
      ...passingPreflight,
      sourceEntryCount: 60,
      sourceTouchAssessment: {
        hardwareCardDetected: true,
        decPolicy: 'cached',
        ykmanAvailable: true,
        entryCount: 60,
        estimatedTapsDirect: 2,
        estimatedTapsAccelerated: 2,
        canAutoCache: false,
        isHardwareFixed: false,
        recommendedStrategy: 'cached-burst',
        summary: '15s caching active',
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

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });

    expect(await screen.findByTestId('cached-burst-ready-alert')).toHaveTextContent(
      /15-second hardware touch caching/i
    );
  });

  it('renders 1-click Restore button on Step 4 when touch policy restore fails', async () => {
    window.vault!.restoreMigrationYubiKeyTouch = vi
      .fn()
      .mockResolvedValue({ ok: true, policy: 'on' });
    vi.mocked(window.vault!.runMigration!).mockResolvedValueOnce({
      ...successRunResponse,
      result: {
        ...successRunResponse.result,
        touchPolicyChanged: true,
        touchPolicyRestored: false,
        touchRestoreError: 'YubiKey unplugged before restore',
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

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });

    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Start Migration' })).toBeEnabled()
    );
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    const failAlert = await screen.findByTestId('yubikey-touch-restore-failed');
    expect(failAlert).toHaveTextContent(/YubiKey unplugged before restore/i);

    fireEvent.click(within(failAlert).getByRole('button', { name: 'Restore YubiKey Touch Policy Now' }));
    await waitFor(() => {
      expect(window.vault?.restoreMigrationYubiKeyTouch).toHaveBeenCalled();
    });
    expect(await screen.findByTestId('yubikey-touch-restored-badge')).toHaveTextContent(
      /restored to on/i
    );
  });

  it('displays pulsing TAP YOUR YUBIKEY NOW banner while waitingForTouch=true and clears when false', async () => {
    let progressCb: ((p: any) => void) | null = null;
    let resolveRun!: (v: MigrationRunIpcResponse) => void;
    window.vault!.onMigrationProgress = vi.fn((cb) => {
      progressCb = cb;
      return () => {
        progressCb = null;
      };
    });
    vi.mocked(window.vault!.runMigration!).mockImplementationOnce(
      () => new Promise<MigrationRunIpcResponse>((resolve) => { resolveRun = resolve; })
    );
    vi.mocked(window.vault!.runMigrationPreflight!).mockResolvedValue({
      ...passingPreflight,
      sourceEntryCount: 20,
      sourceTouchAssessment: {
        hardwareCardDetected: true,
        decPolicy: 'cached',
        ykmanAvailable: true,
        entryCount: 20,
        estimatedTapsDirect: 1,
        estimatedTapsAccelerated: 1,
        canAutoCache: false,
        isHardwareFixed: false,
        recommendedStrategy: 'cached-burst',
        summary: '15s caching active',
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

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Start Migration' })).toBeEnabled()
    );
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    act(() => {
      progressCb?.({
        total: 20,
        completed: 5,
        currentPath: 'bank/chase',
        failed: 0,
        binaryEntries: 0,
        status: 'migrating',
        phaseKind: 'decrypting',
        waitingForTouch: true,
        touchWaitSeconds: 4,
      });
    });

    const tapBanner = await screen.findByTestId('migration-tap-now-banner');
    expect(tapBanner).toHaveTextContent(/TAP YOUR YUBIKEY NOW/i);
    expect(tapBanner).toHaveTextContent(/4s/);
    expect(tapBanner.querySelector('[data-testid="void-singularity"]')).toHaveAttribute(
      'data-variant',
      'singularity-pulse'
    );

    act(() => {
      progressCb?.({
        total: 20,
        completed: 6,
        currentPath: 'bank/amex',
        failed: 0,
        binaryEntries: 0,
        status: 'migrating',
        phaseKind: 'decrypting',
        waitingForTouch: false,
        touchWaitSeconds: 0,
      });
    });

    expect(screen.queryByTestId('migration-tap-now-banner')).not.toBeInTheDocument();
    expect(await screen.findByTestId('migration-fast-batch-status')).toBeInTheDocument();

    await act(async () => {
      resolveRun(successRunResponse);
    });
  });

  it('supports Retry Failed Entries, Finish with Partial, and Discard & Cancel on retryable partial failure', async () => {
    const partialResult: MigrationRunIpcResponse = {
      result: {
        ok: false,
        totalEntries: 10,
        migratedEntries: 8,
        binaryEntries: 1,
        verifiedParity: false,
        mismatches: [],
        cancelled: false,
        sourceDigest: 'a'.repeat(64),
        targetDigest: 'b'.repeat(64),
        retryableSessionId: 'sess-123',
        stagedEntryCount: 8,
        targetCommitted: false,
        errors: [
          { id: 'ghostfolio/duhruh', path: 'ghostfolio/duhruh', message: 'gopass exited with code 11. Timeout gpg: decryption failed' },
          { id: 'work/vpn', path: 'work/vpn', message: 'gopass exited with code 11. Timeout gpg: decryption failed' },
        ],
      },
    };
    window.vault!.retryFailedMigrationEntries = vi.fn().mockResolvedValueOnce({
      result: {
        ...successRunResponse.result,
        totalEntries: 10,
        migratedEntries: 10,
        targetCommitted: true,
      },
      targetVault,
    });
    vi.mocked(window.vault!.runMigration!).mockResolvedValueOnce(partialResult);

    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Start Migration' })).toBeEnabled()
    );
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    const summary = await screen.findByTestId('migration-partial-summary');
    expect(summary).toHaveTextContent(/8 of 10 entries safely staged/i);
    expect(screen.getAllByText('Touch Timeout')).toHaveLength(2);
    expect(screen.getByTestId('finalize-partial-btn')).toHaveTextContent('Finish with 8 / 10');
    expect(screen.getByTestId('discard-migration-btn')).toHaveTextContent('Discard & Cancel');

    fireEvent.click(screen.getByTestId('retry-failed-entries-btn'));
    await waitFor(() => {
      expect(window.vault?.retryFailedMigrationEntries).toHaveBeenCalledWith({
        sessionId: 'sess-123',
      });
    });
    expect(await screen.findByTestId('parity-verified-badge')).toHaveTextContent(
      /10 \/ 10 entries migrated/i
    );
  });

  it('calls finalizePartialMigration and discardMigrationSession from partial failure actions', async () => {
    const partialResult: MigrationRunIpcResponse = {
      result: {
        ok: false,
        totalEntries: 5,
        migratedEntries: 4,
        binaryEntries: 0,
        verifiedParity: false,
        mismatches: [],
        cancelled: false,
        sourceDigest: 'a'.repeat(64),
        targetDigest: 'b'.repeat(64),
        retryableSessionId: 'sess-fin',
        stagedEntryCount: 4,
        targetCommitted: false,
        errors: [{ id: 'x', path: 'x', message: 'Timeout' }],
      },
    };
    window.vault!.finalizePartialMigration = vi.fn().mockResolvedValueOnce({
      ok: true,
      targetVault,
      migratedEntries: 4,
      totalEntries: 5,
    });
    window.vault!.discardMigrationSession = vi.fn().mockResolvedValue(true);
    vi.mocked(window.vault!.runMigration!).mockResolvedValueOnce(partialResult);

    const onClose = vi.fn();
    render(
      <MigrationWizardModal
        open={true}
        onClose={onClose}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/root-pq' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Start Migration' })).toBeEnabled()
    );
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    await screen.findByTestId('finalize-partial-btn');
    fireEvent.click(screen.getByTestId('finalize-partial-btn'));
    await waitFor(() => {
      expect(window.vault?.finalizePartialMigration).toHaveBeenCalledWith({
        sessionId: 'sess-fin',
      });
    });
    expect(await screen.findByTestId('partial-finalized-alert')).toHaveTextContent(
      /Committed 4 of 5/i
    );
  });

  it('defaults New Vault Alias to personal (or custom mount alias) and auto-fills path from getDefaultVaultPath', async () => {
    window.vault!.getDefaultVaultPath = vi.fn().mockImplementation(async (alias?: string) => ({
      path: `/home/user/.void/vaults/${alias || 'personal'}`,
    }));

    const { unmount } = render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[sourceVault]}
        initialSourceVaultId="default"
      />
    );

    expect(screen.getByLabelText('New Vault Alias')).toHaveValue('personal');
    await waitFor(() => {
      expect(window.vault?.getDefaultVaultPath).toHaveBeenCalledWith('personal');
      expect(screen.getByLabelText('Fresh Repository Path')).toHaveValue(
        '/home/user/.void/vaults/personal'
      );
    });
    unmount();

    const workSource: VaultDescriptor = {
      ...sourceVault,
      id: 'work',
      alias: 'work',
    };
    render(
      <MigrationWizardModal
        open={true}
        onClose={vi.fn()}
        vaults={[workSource]}
        initialSourceVaultId="work"
      />
    );

    expect(screen.getByLabelText('New Vault Alias')).toHaveValue('work-2');
    await waitFor(() => {
      expect(window.vault?.getDefaultVaultPath).toHaveBeenCalledWith('work-2');
      expect(screen.getByLabelText('Fresh Repository Path')).toHaveValue(
        '/home/user/.void/vaults/work-2'
      );
    });
  });

  it('shows unambiguous rollback wording when migration fails with no staged session', async () => {
    vi.mocked(window.vault!.runMigration!).mockResolvedValueOnce({
      result: {
        ok: false,
        totalEntries: 2,
        migratedEntries: 0,
        binaryEntries: 0,
        verifiedParity: false,
        mismatches: [],
        cancelled: false,
        sourceDigest: '',
        targetDigest: '',
        targetCommitted: false,
        errors: [
          { id: 'ghostfolio/duhruh', path: 'ghostfolio/duhruh', message: 'Timeout gpg: decryption failed' },
        ],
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

    fireEvent.click(screen.getByTestId('setup-mode-software'));
    fireEvent.change(screen.getByLabelText('Fresh Repository Path'), {
      target: { value: '/home/user/vaults/personal' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Next' }));
    fireEvent.click(screen.getByText(/Advanced: Edit raw recipients/i));
    fireEvent.change(screen.getByLabelText(/Target age Recipients/i), {
      target: {
        value: 'age1pq1primary0000000000000000000000000000000000000000000\nage1pq1backup00000000000000000000000000000000000000000000',
      },
    });
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Start Migration' })).toBeEnabled()
    );
    fireEvent.click(screen.getByRole('button', { name: 'Start Migration' }));

    const note = await screen.findByTestId('migration-rollback-note');
    expect(note).toHaveTextContent(/Migration did not finish/i);
    expect(note).toHaveTextContent(/default vault has not changed/i);
    expect(note).not.toHaveTextContent(/Migration completed/i);
  });
});
