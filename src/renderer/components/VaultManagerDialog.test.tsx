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
        writeReadme: true,
      });
    });
  });

  it('allows disabling README generation on create and supports README dialog on mounted vaults', async () => {
    const previewReadme = vi.fn().mockResolvedValue({
      exists: false,
      isVoidManaged: false,
      isNested: true,
      relativeSubdir: 'secrets',
      previewMarkdown: '# Preview\n\n<script>alert(1)</script>\n\n[Docs](https://duhruh.me/void/docs.html)',
    });
    const getReadmeStatus = vi.fn().mockResolvedValue({
      exists: true,
      isVoidManaged: false,
      isNested: false,
      previewMarkdown: '# Void Vault README',
    });
    const writeReadme = vi.fn().mockResolvedValue({
      ok: true,
      written: true,
      existedBefore: true,
      overwrote: true,
      skippedExisting: false,
      committed: true,
      isNested: false,
    });

    Object.assign(window.vault!, { previewReadme, getReadmeStatus, writeReadme });

    render(
      <VaultManagerDialog
        open={true}
        onClose={vi.fn()}
        vaults={sampleVaults}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onStartMigration={vi.fn()}
      />
    );

    // Open README dialog on a mounted vault
    fireEvent.click(screen.getByTestId(`vault-readme-btn-${sampleVaults[1].id}`));
    expect(await screen.findByTestId('vault-readme-dialog')).toBeInTheDocument();
    expect(await screen.findByTestId('vault-dialog-readme-status-chip')).toHaveTextContent(
      /Custom README exists/i
    );
    fireEvent.click(screen.getByTestId('vault-dialog-readme-write-btn'));
    await waitFor(() => {
      expect(writeReadme).toHaveBeenCalledWith({
        vaultId: sampleVaults[1].id,
        overwrite: true,
        commit: true,
        syncAfter: false,
      });
    });
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    await waitFor(() => {
      expect(screen.queryByTestId('vault-readme-dialog')).not.toBeInTheDocument();
    });

    // Unchecking writeReadme on Create New Vault omits writeReadme from createVault
    fireEvent.click(screen.getByRole('tab', { name: 'Create New Vault' }));
    const checkbox = screen.getByTestId('create-readme-checkbox');
    expect(checkbox).toBeChecked();
    fireEvent.click(checkbox);
    expect(checkbox).not.toBeChecked();

    fireEvent.change(screen.getByLabelText('Vault Alias'), { target: { value: 'no-readme' } });
    fireEvent.change(screen.getByLabelText('Repository Directory Path'), {
      target: { value: '/vaults/no-readme' },
    });
    fireEvent.change(screen.getByLabelText(/Initial age Recipients/i), {
      target: { value: 'age1pq1primary0000000000000000000000000000000000000000000' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create Vault' }));

    await waitFor(() => {
      expect(window.vault?.createVault).toHaveBeenCalledWith({
        alias: 'no-readme',
        kind: 'void-native',
        path: '/vaults/no-readme',
        vcs: 'jj',
        recipients: ['age1pq1primary0000000000000000000000000000000000000000000'],
      });
    });
  });

  it('auto-checks README when attaching a remote to a new local vault with no README, and defaults unchecked when README exists', async () => {
    const getRemote = vi.fn().mockResolvedValue({
      remoteUrl: null,
      sshAuthMode: 'void-managed',
      vcs: 'jj',
      readmeExists: false,
      readmeIsVoidManaged: false,
      isNested: false,
    });
    const setRemote = vi.fn().mockResolvedValue({
      vault: { ...sampleVaults[1], remoteUrl: 'git@github.com:duhruh/fresh.git' },
      remote: {
        remoteUrl: 'git@github.com:duhruh/fresh.git',
        sshAuthMode: 'void-managed',
        readmeExists: true,
        readmeIsVoidManaged: true,
      },
      pushed: true,
      readmeWritten: true,
    });
    const ensureSshKey = vi.fn().mockResolvedValue({
      keyId: 'personal',
      keyPath: '/tmp/personal_ed25519',
      publicKeyPath: '/tmp/personal_ed25519.pub',
      publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest void',
      fingerprint: 'SHA256:testfp',
      algorithm: 'ed25519',
      created: true,
    });
    Object.assign(window.vault!, {
      getRemote,
      setRemote,
      ensureSshKey,
      getGhCliStatus: vi.fn().mockResolvedValue({ available: false, authenticated: false }),
      testRemote: vi.fn().mockResolvedValue({ ok: true, reachable: true, empty: true, message: 'OK' }),
    });

    render(
      <VaultManagerDialog
        open={true}
        onClose={vi.fn()}
        vaults={sampleVaults}
        onRefresh={vi.fn().mockResolvedValue(undefined)}
        onStartMigration={vi.fn()}
      />
    );

    fireEvent.click(screen.getByTestId(`configure-remote-btn-${sampleVaults[1].id}`));
    expect(await screen.findByTestId('configure-remote-dialog')).toBeInTheDocument();
    await waitFor(() => expect(getRemote).toHaveBeenCalledWith(sampleVaults[1].id));

    fireEvent.change(screen.getByTestId('edit-remote-url-input'), {
      target: { value: 'git@github.com:duhruh/fresh.git' },
    });

    const readmeCheckbox = await screen.findByTestId('edit-remote-readme-checkbox');
    expect(readmeCheckbox).toBeChecked();

    fireEvent.click(screen.getByTestId('save-and-sync-remote-btn'));
    await waitFor(() => {
      expect(setRemote).toHaveBeenCalledWith(
        expect.objectContaining({
          vaultId: sampleVaults[1].id,
          remoteUrl: 'git@github.com:duhruh/fresh.git',
          pushNow: true,
          writeReadme: true,
        })
      );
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

  it('opens Configure Remote dialog and saves remote with sync', async () => {
    const getRemote = vi.fn().mockResolvedValue({
      remoteUrl: 'git@github.com:duhruh/old-vault.git',
      sshAuthMode: 'void-managed',
      vcs: 'jj',
      githubRepo: {
        owner: 'duhruh',
        repo: 'old-vault',
        sshUrl: 'git@github.com:duhruh/old-vault.git',
        deployKeysUrl: 'https://github.com/duhruh/old-vault/settings/keys/new',
      },
    });
    const setRemote = vi.fn().mockResolvedValue({
      vault: { ...sampleVaults[0], remoteUrl: 'git@github.com:duhruh/new-vault.git' },
      remote: {
        remoteUrl: 'git@github.com:duhruh/new-vault.git',
        sshAuthMode: 'void-managed',
      },
      pushed: true,
    });
    const ensureSshKey = vi.fn().mockResolvedValue({
      keyId: 'vault-pq',
      keyPath: '/tmp/vault-pq_ed25519',
      publicKeyPath: '/tmp/vault-pq_ed25519.pub',
      publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest void',
      fingerprint: 'SHA256:testfp',
      algorithm: 'ed25519',
      created: true,
    });
    const getGhCliStatus = vi.fn().mockResolvedValue({ available: true, authenticated: true, username: 'duhruh' });
    const testRemote = vi.fn().mockResolvedValue({ ok: true, reachable: true, empty: false, message: 'OK' });

    Object.assign(window.vault!, {
      getRemote,
      setRemote,
      ensureSshKey,
      getGhCliStatus,
      testRemote,
    });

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

    const configureBtn = screen.getByTestId(`configure-remote-btn-${sampleVaults[0].id}`);
    fireEvent.click(configureBtn);

    expect(await screen.findByTestId('configure-remote-dialog')).toBeInTheDocument();
    await waitFor(() => {
      expect(getRemote).toHaveBeenCalledWith(sampleVaults[0].id);
    });
    await waitFor(() => {
      expect(ensureSshKey).toHaveBeenCalled();
    });

    const urlInput = screen.getByTestId('edit-remote-url-input');
    fireEvent.change(urlInput, { target: { value: 'git@github.com:duhruh/new-vault.git' } });
    fireEvent.click(screen.getByTestId('save-and-sync-remote-btn'));

    await waitFor(() => {
      expect(setRemote).toHaveBeenCalledWith(
        expect.objectContaining({
          vaultId: sampleVaults[0].id,
          remoteUrl: 'git@github.com:duhruh/new-vault.git',
          pushNow: true,
        })
      );
    });
    expect(onRefresh).toHaveBeenCalled();
  });

  it('supports cloning a vault from remote URL and displays detected format', async () => {
    const cloneVault = vi.fn().mockResolvedValue({
      vault: {
        id: 'my-vault',
        alias: 'my-vault',
        kind: 'void-native',
        supportsEncryptedIndex: true,
        supportsNativePQ: true,
        remoteUrl: 'git@github.com:duhruh/my-vault.git',
      },
      detectedKind: 'void-native',
      needsIdentityAttachment: true,
      remoteUrl: 'git@github.com:duhruh/my-vault.git',
    });
    const getDefaultVaultPath = vi.fn().mockResolvedValue({ path: 'C:\\Users\\test\\.void\\vaults\\my-vault' });
    const ensureSshKey = vi.fn().mockResolvedValue({
      keyId: 'my-vault',
      keyPath: '/tmp/my-vault_ed25519',
      publicKeyPath: '/tmp/my-vault_ed25519.pub',
      publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest void',
      fingerprint: 'SHA256:testfp',
      algorithm: 'ed25519',
      created: true,
    });
    const getGhCliStatus = vi.fn().mockResolvedValue({ available: false, authenticated: false });

    Object.assign(window.vault!, {
      cloneVault,
      getDefaultVaultPath,
      ensureSshKey,
      getGhCliStatus,
    });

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

    fireEvent.click(screen.getByTestId('clone-vault-tab'));
    fireEvent.change(screen.getByTestId('clone-remote-url-input'), {
      target: { value: 'git@github.com:duhruh/my-vault.git' },
    });

    await waitFor(() => {
      expect(screen.getByTestId('clone-vault-path')).toHaveValue('C:\\Users\\test\\.void\\vaults\\my-vault');
    });

    fireEvent.click(screen.getByTestId('clone-vault-submit-btn'));
    expect(await screen.findByTestId('clone-vault-result')).toHaveTextContent(/Void Native/i);
    expect(cloneVault).toHaveBeenCalledWith(
      expect.objectContaining({
        remoteUrl: 'git@github.com:duhruh/my-vault.git',
        alias: 'my-vault',
      })
    );
    expect(onRefresh).toHaveBeenCalled();
  });
});
