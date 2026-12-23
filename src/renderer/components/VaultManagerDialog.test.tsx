import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import VaultManagerDialog from './VaultManagerDialog';
import type { VaultDescriptor, VcsCapabilities } from '../../main/core/types';

const sampleVaults: VaultDescriptor[] = [
  {
    id: 'default',
    alias: 'root',
    kind: 'gopass',
    supportsEncryptedIndex: false,
    supportsNativePQ: false,
    isDefault: true,
    path: '/home/user/.password-store',
  },
  {
    id: 'personal',
    alias: 'personal',
    kind: 'void-native',
    supportsEncryptedIndex: true,
    supportsNativePQ: true,
    vcs: 'jj',
    path: '/home/user/vaults/personal',
  },
  {
    id: 'shared',
    alias: 'shared',
    kind: 'age-git',
    supportsEncryptedIndex: false,
    supportsNativePQ: true,
    vcs: 'git',
    path: '/home/user/vaults/shared',
  },
];

const capsWithJj: VcsCapabilities = {
  jjInstalled: true,
  defaultVcs: 'jj',
  ageAvailable: true,
  ageBinary: 'age',
  ageVersion: '1.3.0',
  ageSupportsPQ: true,
  gopassAvailable: true,
  gpgAvailable: true,
  plugins: [],
};

const capsWithoutJjOrGopass: VcsCapabilities = {
  jjInstalled: false,
  defaultVcs: 'git',
  ageAvailable: true,
  ageBinary: 'age',
  ageVersion: '1.3.0',
  ageSupportsPQ: true,
  gopassAvailable: false,
  gpgAvailable: false,
  plugins: [],
};

describe('VaultManagerDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.vault = {
      copyField: vi.fn(),
      getVcsCapabilities: vi.fn().mockResolvedValue(capsWithJj),
      createVault: vi.fn().mockResolvedValue(sampleVaults[1]),
      mountVault: vi.fn().mockResolvedValue(sampleVaults[1]),
      unmountVault: vi.fn().mockResolvedValue(true),
      setDefaultVault: vi.fn().mockResolvedValue(undefined),
      listIdentities: vi.fn().mockResolvedValue({
        age: {
          available: true,
          supportsPQ: true,
          identities: [],
          plugins: [],
          checks: [],
          yubikeyPqCaveat: 'caveat',
        },
        gpg: {
          available: false,
          recipientCount: null,
          keys: [],
          cliCommands: [],
        },
      }),
    };
    window.windowControl = {
      selectDirectory: vi.fn().mockResolvedValue('/new/vault/dir'),
    } as any;
  });

  it('displays mounted vaults with kind badges and Upgrade to Age PQ nudge for gopass', async () => {
    const onStartMigration = vi.fn();
    render(
      <VaultManagerDialog
        open={true}
        onClose={vi.fn()}
        vaults={sampleVaults}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onStartMigration={onStartMigration}
      />
    );

    expect(screen.getByText('GPG · Classical')).toBeInTheDocument();
    expect(screen.getByText('Void Native · Age PQ')).toBeInTheDocument();
    expect(screen.getByText('Age Git · Age PQ')).toBeInTheDocument();

    const upgradeBtn = screen.getByRole('button', { name: /Upgrade to Age PQ/i });
    fireEvent.click(upgradeBtn);
    expect(onStartMigration).toHaveBeenCalledWith('default');
  });

  it('defaults Create New Vault to Void Native and jj when jj is installed', async () => {
    const onRefresh = vi.fn().mockResolvedValue(undefined);
    render(
      <VaultManagerDialog
        open={true}
        onClose={vi.fn()}
        vaults={sampleVaults}
        onRefresh={onRefresh}
        onStartMigration={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(window.vault?.getVcsCapabilities).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByRole('tab', { name: 'Create New Vault' }));

    expect(screen.getByTestId('create-vault-kind')).toHaveValue('void-native');
    expect(screen.getByTestId('create-vault-vcs')).toHaveValue('jj');

    fireEvent.change(screen.getByLabelText('Vault Alias'), { target: { value: 'main-pq' } });
    fireEvent.change(screen.getByLabelText('Repository Directory Path'), {
      target: { value: '/vaults/main-pq' },
    });

    // H15: Void Native creation requires >=1 recipient
    expect(screen.getByRole('button', { name: 'Create Vault' })).toBeDisabled();

    fireEvent.change(screen.getByLabelText(/Initial age Recipients/i), {
      target: {
        value:
          '# primary, with comma in comment\nage1pq1primary0000000000000000000000000000000000000000000',
      },
    });
    expect(screen.getByRole('button', { name: 'Create Vault' })).toBeEnabled();
    fireEvent.click(screen.getByRole('button', { name: 'Create Vault' }));

    await waitFor(() => {
      expect(window.vault?.createVault).toHaveBeenCalledWith({
        alias: 'main-pq',
        kind: 'void-native',
        path: '/vaults/main-pq',
        vcs: 'jj',
        recipients: ['age1pq1primary0000000000000000000000000000000000000000000'],
      });
    });
  });

  it('falls back to git and hides legacy gopass creation when jj/gopass/gpg are absent', async () => {
    vi.mocked(window.vault!.getVcsCapabilities!).mockResolvedValueOnce(capsWithoutJjOrGopass);

    render(
      <VaultManagerDialog
        open={true}
        onClose={vi.fn()}
        vaults={sampleVaults}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onStartMigration={vi.fn()}
      />
    );

    await waitFor(() => {
      expect(window.vault?.getVcsCapabilities).toHaveBeenCalledTimes(1);
    });

    fireEvent.click(screen.getByRole('tab', { name: 'Create New Vault' }));

    expect(screen.getByTestId('create-vault-vcs')).toHaveValue('git');
    expect(screen.getByText(/using git fallback/i)).toBeInTheDocument();

    // Open Vault Format select menu and verify legacy gopass option is gated out
    fireEvent.mouseDown(screen.getByLabelText('Vault Format'));
    expect(screen.queryByRole('option', { name: /gopass \/ GPG/i })).not.toBeInTheDocument();
  });

  it('re-checks capabilities via Refresh button and window focus when age is missing', async () => {
    const missingAgeCaps = {
      ...capsWithJj,
      ageAvailable: false,
      ageSupportsPQ: false,
    };

    vi.mocked(window.vault!.getVcsCapabilities!)
      .mockResolvedValueOnce(missingAgeCaps)
      .mockResolvedValueOnce(missingAgeCaps)
      .mockResolvedValueOnce(capsWithJj);

    render(
      <VaultManagerDialog
        open={true}
        onClose={vi.fn()}
        vaults={sampleVaults}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onStartMigration={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Create New Vault' }));
    expect(
      await screen.findByText(/age is required to create Void Native or Age Git vaults/i)
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => {
      expect(window.vault?.getVcsCapabilities).toHaveBeenCalledTimes(2);
    });
    expect(
      screen.getByText(/age is required to create Void Native or Age Git vaults/i)
    ).toBeInTheDocument();

    fireEvent(window, new Event('focus'));
    await waitFor(() => {
      expect(window.vault?.getVcsCapabilities).toHaveBeenCalledTimes(3);
    });
    await waitFor(() => {
      expect(
        screen.queryByText(/age is required to create Void Native or Age Git vaults/i)
      ).not.toBeInTheDocument();
    });
  });
});
