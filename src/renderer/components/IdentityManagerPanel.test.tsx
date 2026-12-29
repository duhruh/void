import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import IdentityManagerPanel from './IdentityManagerPanel';
import type { IdentityInventory, RecipientInfo, VaultDescriptor } from '../../main/core/types';

const ageVault: VaultDescriptor = {
  id: 'personal',
  alias: 'personal',
  kind: 'void-native',
  supportsEncryptedIndex: true,
  supportsNativePQ: true,
  vcs: 'jj',
  path: '/vaults/personal',
};

const initialRecipients: RecipientInfo[] = [
  {
    id: 'age1pq1primary0000000000000000000000000000000000000000000',
    kind: 'age-pq',
    isPostQuantum: true,
    label: 'Primary',
  },
  {
    id: 'age1yubikey1hw00000000000000000000000000000000000000000',
    kind: 'age-plugin',
    algorithm: 'yubikey',
    isHardwareBacked: true,
  },
];

const mockInventory: IdentityInventory = {
  age: {
    available: true,
    binary: 'age',
    version: '1.3.1',
    supportsPQ: true,
    identities: [],
    plugins: [
      {
        name: 'yubikey',
        binary: 'age-plugin-yubikey',
        available: true,
        version: '0.5.0',
        recipientPrefix: 'age1yubikey1',
        setupGuide: 'Install age-plugin-yubikey.',
        platformSupported: true,
      },
      {
        name: 'fido2-hmac',
        binary: 'age-plugin-fido2-hmac',
        available: false,
        recipientPrefix: 'age1fido2hmac1',
        setupGuide: 'Install age-plugin-fido2-hmac from GitHub Releases.',
        platformSupported: true,
      },
    ],
    checks: [],
    yubikeyPqCaveat: 'Current YubiKey silicon lacks native ML-KEM support.',
  },
  gpg: {
    available: true,
    version: 'gpg (GnuPG) 2.4.5',
    recipientCount: 1,
    touchPolicy: { dec: 'off', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
    keys: [
      {
        keyId: '60F4A2597C4CA693',
        uid: 'Alice <alice@example.com>',
        algorithm: 'Ed25519',
        expiration: '2027-01-01',
        expired: false,
        cliCommands: [],
      },
    ],
    cliCommands: [
      {
        label: 'Enforce YubiKey touch on decrypt (UIF)',
        command: 'ykman openpgp keys set-touch dec on',
      },
      {
        label: 'Add backup recovery recipient',
        command: 'gopass recipients add <backup-key-id>',
      },
    ],
  },
};

describe('IdentityManagerPanel', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };
    window.vault = {
      copyField: vi.fn(),
      listIdentities: vi.fn().mockResolvedValue(mockInventory),
      getRecipients: vi.fn().mockResolvedValue(initialRecipients),
      addRecipient: vi.fn().mockResolvedValue([
        ...initialRecipients,
        {
          id: 'age1pq1recovery00000000000000000000000000000000000000000',
          kind: 'age-pq',
          isPostQuantum: true,
        },
      ]),
      removeRecipient: vi.fn().mockResolvedValue([initialRecipients[0]]),
      rotateRecipients: vi.fn().mockResolvedValue({
        ok: true,
        rotatedEntries: 5,
        binaryEntries: 1,
        recipients: initialRecipients,
      }),
    };
  });

  it('renders age PQ status, plugin matrix, YubiKey PQ caveat, and supports add/remove/rotate lifecycle', async () => {
    render(<IdentityManagerPanel vaults={[ageVault]} open={true} />);

    expect(await screen.findByTestId('yubikey-pq-caveat')).toHaveTextContent(/lacks native ML-KEM/i);
    expect(screen.getByTestId('plugin-card-yubikey')).toHaveTextContent('Installed v0.5.0');
    expect(screen.getByTestId('plugin-card-fido2-hmac')).toHaveTextContent('Install age-plugin-fido2-hmac');

    await waitFor(() => {
      expect(window.vault?.getRecipients).toHaveBeenCalledWith('personal');
    });

    // Add recipient
    fireEvent.change(screen.getByLabelText('Add age recipient'), {
      target: { value: 'age1pq1recovery00000000000000000000000000000000000000000' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add Recipient' }));

    await waitFor(() => {
      expect(window.vault?.addRecipient).toHaveBeenCalledWith(
        'personal',
        'age1pq1recovery00000000000000000000000000000000000000000'
      );
    });

    // Remove recipient
    const removeBtn = screen.getByRole('button', {
      name: `Remove recipient ${initialRecipients[1].id}`,
    });
    fireEvent.click(removeBtn);

    await waitFor(() => {
      expect(window.vault?.removeRecipient).toHaveBeenCalledWith('personal', initialRecipients[1].id);
    });

    // Rotate & Re-encrypt
    fireEvent.click(screen.getByRole('button', { name: /Rotate & Re-encrypt/i }));

    await waitFor(() => {
      expect(window.vault?.rotateRecipients).toHaveBeenCalledWith('personal');
    });
    expect(await screen.findByText(/Re-encrypted 5 entries \(1 binary\)/i)).toBeInTheDocument();
  });

  it('displays read-only GPG inspection metadata and copies CLI remediation commands', async () => {
    render(<IdentityManagerPanel vaults={[ageVault]} open={true} />);

    expect(await screen.findByTestId('gpg-readonly-section')).toHaveTextContent('Read-Only Inspection');
    expect(screen.getByText('Alice <alice@example.com>')).toBeInTheDocument();
    expect(screen.getByText('Ed25519')).toBeInTheDocument();
    expect(screen.getByText('Exp: 2027-01-01')).toBeInTheDocument();
    expect(screen.getByText(/UIF Touch · dec: off/i)).toBeInTheDocument();
    expect(screen.getByText('Recipients: 1')).toBeInTheDocument();

    const copyBtn = screen.getByRole('button', {
      name: 'Copy command: Enforce YubiKey touch on decrypt (UIF)',
    });
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(window.clipboard.writeText).toHaveBeenCalledWith(
        'ykman openpgp keys set-touch dec on',
        false
      );
    });
  });

  it('surfaces an amber Rotation required banner when needsRotation is true on the selected vault', async () => {
    render(
      <IdentityManagerPanel
        vaults={[{ ...ageVault, needsRotation: true }]}
        open={true}
      />
    );

    expect(await screen.findByTestId('rotation-required-banner')).toHaveTextContent(
      /Rotation required/i
    );
  });

  it('shows optional plugin messaging and one-click install/download actions for missing age and plugins', async () => {
    const missingAgeInventory: IdentityInventory = {
      ...mockInventory,
      age: {
        ...mockInventory.age,
        available: false,
        version: undefined,
        supportsPQ: false,
        plugins: [
          {
            name: 'yubikey',
            binary: 'age-plugin-yubikey',
            available: false,
            recipientPrefix: 'age1yubikey1',
            setupGuide: 'Install age-plugin-yubikey.',
            downloadUrl: 'https://github.com/str4d/age-plugin-yubikey/releases/latest',
            platformSupported: true,
          },
        ],
      },
    };

    window.windowControl = {
      openExternal: vi.fn().mockResolvedValue(true),
    } as any;
    window.security = {
      getPostureAudit: vi.fn(),
      installTool: vi.fn().mockResolvedValue({
        ok: true,
        toolId: 'age',
        message: 'Installed age v1.4.0.',
      }),
    };
    window.vault!.listIdentities = vi
      .fn()
      .mockResolvedValueOnce(missingAgeInventory)
      .mockResolvedValueOnce(mockInventory);

    render(<IdentityManagerPanel vaults={[ageVault]} open={true} />);

    expect(
      await screen.findByText(/Optional hardware plugins for/i)
    ).toBeInTheDocument();
    expect(screen.getByTestId('plugin-card-yubikey')).toHaveTextContent(
      'Optional · Not installed'
    );

    // Click Install age
    fireEvent.click(screen.getByRole('button', { name: 'Install age' }));
    await waitFor(() => {
      expect(window.security?.installTool).toHaveBeenCalledWith('age');
    });
    await waitFor(() => {
      expect(window.vault?.listIdentities).toHaveBeenCalledTimes(2);
    });
    expect(await screen.findByText(/Installed age v1\.4\.0\./i)).toBeInTheDocument();

    // Open plugin download page when missing
    window.vault!.listIdentities = vi.fn().mockResolvedValue(missingAgeInventory);
    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    const pluginDownloadBtn = await screen.findByRole('button', {
      name: 'Download page for age-plugin-yubikey',
    });
    fireEvent.click(pluginDownloadBtn);
    await waitFor(() => {
      expect(window.windowControl.openExternal).toHaveBeenCalledWith(
        'https://github.com/str4d/age-plugin-yubikey/releases/latest'
      );
    });
  });

  it('truncates very long age1pq1 recipients and copies the full key on click', async () => {
    const longPqId = `age1pq1${'a'.repeat(1800)}endkey`;
    window.vault!.getRecipients = vi.fn().mockResolvedValue([
      {
        id: longPqId,
        kind: 'age-pq',
        isPostQuantum: true,
      },
    ]);

    render(<IdentityManagerPanel vaults={[ageVault]} open={true} />);

    const textEl = await screen.findByTestId(`recipient-text-${longPqId}`);
    expect(textEl.textContent).toContain('…');
    expect(textEl.textContent!.length).toBeLessThan(60);

    const copyBtn = screen.getByRole('button', { name: `Copy recipient ${longPqId}` });
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(window.clipboard.writeText).toHaveBeenCalledWith(longPqId, false);
    });
  });
});
