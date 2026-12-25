import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import SecurityPostureCard from './SecurityPostureCard';
import type { SecurityPostureReport } from '../../main/securityPosture';

const riskReport: SecurityPostureReport = {
  overallStatus: 'risk',
  checkedAt: '2026-12-22T12:00:00.000Z',
  yubikey: { dec: 'off', sig: 'on', aut: 'on', detected: true, ykmanAvailable: true },
  gpgAgent: {
    defaultCacheTtl: 600,
    maxCacheTtl: 7200,
    defaultCacheTtlExplicit: false,
    maxCacheTtlExplicit: false,
  },
  recipientCount: 1,
  algorithms: {
    available: true,
    algorithms: ['Ed25519'],
    hasClassicalOnly: true,
    hasPostQuantum: false,
    keyCount: 1,
  },
  pinentryActive: true,
  checks: [
    {
      id: 'yubikey-touch',
      title: 'YubiKey Touch Policy (UIF)',
      severity: 'risk',
      statusLabel: 'Risk',
      summary: 'Decrypt touch policy is OFF while gpg-agent PIN caching is enabled.',
      detail: 'Decrypt: off · Sign: on · Authenticate: on',
      remediationCommand: 'ykman openpgp keys set-touch dec on',
    },
    {
      id: 'vault-recipients',
      title: 'Vault Recipient Redundancy',
      severity: 'risk',
      statusLabel: 'Risk',
      summary: 'Single-recipient vault detected.',
      remediationCommand: 'gopass recipients add <backup-key-id>',
    },
    {
      id: 'pinentry-void',
      title: 'Void Pinentry Integration',
      severity: 'pass',
      statusLabel: 'Active',
      summary: 'pinentry-void is active as your default GPG passphrase prompt.',
    },
  ],
};

const passReport: SecurityPostureReport = {
  ...riskReport,
  overallStatus: 'pass',
  recipientCount: 2,
  checks: [
    {
      id: 'yubikey-touch',
      title: 'YubiKey Touch Policy (UIF)',
      severity: 'pass',
      statusLabel: 'Pass',
      summary: 'Decrypt touch policy is enforced (on).',
    },
  ],
};

describe('SecurityPostureCard', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };
    window.security = {
      getPostureAudit: vi.fn().mockResolvedValue(riskReport),
    };
  });

  it('loads and displays posture report when opened', async () => {
    render(<SecurityPostureCard open={true} />);

    await waitFor(() => {
      expect(window.security?.getPostureAudit).toHaveBeenCalledTimes(1);
    });

    expect(await screen.findByTestId('posture-overall-badge')).toHaveTextContent('Risk');
    expect(screen.getByText('YubiKey Touch Policy (UIF)')).toBeInTheDocument();
    expect(screen.getByText('ykman openpgp keys set-touch dec on')).toBeInTheDocument();
    expect(screen.getByText('gopass recipients add <backup-key-id>')).toBeInTheDocument();
    expect(screen.getByText('Active')).toBeInTheDocument();
  });

  it('copies remediation command via window.clipboard.writeText(cmd, false)', async () => {
    render(<SecurityPostureCard open={true} />);

    const copyBtn = await screen.findByRole('button', {
      name: 'Copy remediation command for YubiKey Touch Policy (UIF)',
    });
    fireEvent.click(copyBtn);

    await waitFor(() => {
      expect(window.clipboard.writeText).toHaveBeenCalledWith(
        'ykman openpgp keys set-touch dec on',
        false
      );
    });
  });

  it('re-runs audit when Refresh button is clicked', async () => {
    vi.mocked(window.security!.getPostureAudit)
      .mockResolvedValueOnce(riskReport)
      .mockResolvedValueOnce(passReport);

    render(<SecurityPostureCard open={true} />);
    expect(await screen.findByTestId('posture-overall-badge')).toHaveTextContent('Risk');

    fireEvent.click(screen.getByRole('button', { name: /Refresh/i }));

    await waitFor(() => {
      expect(window.security?.getPostureAudit).toHaveBeenCalledTimes(2);
    });
    expect(await screen.findByTestId('posture-overall-badge')).toHaveTextContent('Pass');
  });

  it('does not invoke audit when closed', () => {
    render(<SecurityPostureCard open={false} />);
    expect(window.security?.getPostureAudit).not.toHaveBeenCalled();
  });

  it('supports one-click TTL fix, enable pinentry, install ykman, download link, identity manager, and YubiKey Admin PIN modal', async () => {
    const actionableReport: SecurityPostureReport = {
      ...riskReport,
      checks: [
        {
          id: 'yubikey-touch',
          title: 'YubiKey Touch Policy (UIF)',
          severity: 'info',
          statusLabel: 'ykman missing',
          summary: 'Install ykman.',
          actions: [
            { id: 'install-ykman', label: 'Install ykman', kind: 'install-tool', toolId: 'ykman', variant: 'contained' },
            { id: 'download-ykman', label: 'Download Page', kind: 'open-url', url: 'https://www.yubico.com/support/download/yubikey-manager/', variant: 'outlined' },
          ],
        },
        {
          id: 'yubikey-touch-risk',
          title: 'YubiKey Decrypt Touch',
          severity: 'risk',
          statusLabel: 'Risk',
          summary: 'Touch policy is off.',
          actions: [
            { id: 'set-yubikey-touch', label: 'Require Touch on Decrypt', kind: 'set-yubikey-touch', variant: 'contained', requiresAdminPin: true },
          ],
        },
        {
          id: 'gpg-agent-ttl',
          title: 'GPG Agent PIN Cache TTL',
          severity: 'warn',
          statusLabel: 'Warning',
          summary: 'Long TTL.',
          remediationCommand: 'default-cache-ttl 60\nmax-cache-ttl 300',
          actions: [
            { id: 'fix-gpg-agent-ttl', label: 'Update GPG Agent PIN Cache TTL', kind: 'fix-gpg-agent-ttl', variant: 'contained' },
          ],
        },
        {
          id: 'vault-recipients',
          title: 'Vault Recipient Redundancy',
          severity: 'risk',
          statusLabel: 'Risk',
          summary: 'Single recipient.',
          actions: [
            { id: 'open-identity-manager', label: 'Manage Keys & Recipients', kind: 'open-identity-manager', variant: 'outlined' },
          ],
        },
        {
          id: 'pinentry-void',
          title: 'Void Pinentry Integration',
          severity: 'warn',
          statusLabel: 'Inactive',
          summary: 'Inactive.',
          actions: [
            { id: 'enable-pinentry-void', label: 'Enable Void Pinentry', kind: 'enable-pinentry-void', variant: 'contained' },
          ],
        },
      ],
    };

    const onOpenIdentityManager = vi.fn();
    window.windowControl = {
      openExternal: vi.fn().mockResolvedValue(true),
    } as any;
    window.security = {
      getPostureAudit: vi.fn().mockResolvedValue(actionableReport),
      hardenGpgAgentTtl: vi.fn().mockResolvedValue({
        ok: true,
        changed: true,
        defaultCacheTtl: 60,
        maxCacheTtl: 300,
        reloaded: true,
      }),
      enableVoidPinentry: vi.fn().mockResolvedValue({ ok: true, status: { active: true } as any }),
      installTool: vi.fn().mockResolvedValue({ ok: true, toolId: 'ykman', message: 'Installed ykman via winget.' }),
      setYubiKeyTouchPolicy: vi.fn().mockResolvedValue({
        ok: true,
        slot: 'dec',
        policy: 'on',
        message: 'YubiKey OpenPGP dec touch policy set to "on".',
      }),
    };

    render(
      <SecurityPostureCard
        open={true}
        onOpenIdentityManager={onOpenIdentityManager}
      />
    );

    // 1. Update GPG Agent PIN Cache TTL
    fireEvent.click(await screen.findByRole('button', { name: 'Update GPG Agent PIN Cache TTL' }));
    await waitFor(() => {
      expect(window.security?.hardenGpgAgentTtl).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByTestId('posture-action-feedback')).toHaveTextContent(
      /default-cache-ttl 60s/i
    );

    // 2. Enable Void Pinentry
    fireEvent.click(screen.getByRole('button', { name: 'Enable Void Pinentry' }));
    await waitFor(() => {
      expect(window.security?.enableVoidPinentry).toHaveBeenCalledTimes(1);
    });

    // 3. Install ykman & open Download Page
    fireEvent.click(screen.getByRole('button', { name: 'Install ykman' }));
    await waitFor(() => {
      expect(window.security?.installTool).toHaveBeenCalledWith('ykman');
    });
    fireEvent.click(screen.getByRole('button', { name: 'Download Page' }));
    await waitFor(() => {
      expect(window.windowControl.openExternal).toHaveBeenCalledWith(
        'https://www.yubico.com/support/download/yubikey-manager/'
      );
    });

    // 4. Manage Keys & Recipients callback
    fireEvent.click(screen.getByRole('button', { name: 'Manage Keys & Recipients' }));
    expect(onOpenIdentityManager).toHaveBeenCalledTimes(1);

    // 5. YubiKey Admin PIN modal
    fireEvent.click(screen.getByRole('button', { name: 'Require Touch on Decrypt' }));
    expect(await screen.findByTestId('yubikey-touch-dialog')).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText('OpenPGP Admin PIN'), {
      target: { value: '12345678' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Apply Touch Policy' }));
    await waitFor(() => {
      expect(window.security?.setYubiKeyTouchPolicy).toHaveBeenCalledWith({
        policy: 'on',
        adminPin: '12345678',
        slot: 'dec',
      });
    });
  });

  it('opens Ask Crypto & PQ Advisor drawer and launches Migration Wizard action', async () => {
    const onUpgradeToAgePq = vi.fn();
    window.workflows = {
      askCryptoAdvisor: vi.fn().mockResolvedValue({
        question: 'Should I upgrade my vault to post-quantum encryption?',
        answer: 'Your vault uses classical encryption. Launch the Migration Wizard to add Age PQ.',
        source: 'deterministic',
        aiStatus: 'disabled',
        findings: [],
        actions: [
          {
            id: 'launch-pq-migration',
            label: 'Launch PQ Migration Wizard',
            kind: 'open-migration-wizard',
            description: 'Non-destructively migrate to Age PQ.',
            primary: true,
          },
        ],
        privateKeysAccessed: false,
        generatedAt: 1700000000000,
      }),
    } as any;

    render(<SecurityPostureCard open={true} onUpgradeToAgePq={onUpgradeToAgePq} />);

    fireEvent.click(screen.getByTestId('crypto-advisor-toggle'));
    fireEvent.click(await screen.findByRole('button', { name: 'Ask' }));

    await waitFor(() => {
      expect(window.workflows?.askCryptoAdvisor).toHaveBeenCalledWith({
        question: 'Should I upgrade my vault to post-quantum encryption?',
      });
    });

    expect(await screen.findByTestId('crypto-advisor-response')).toHaveTextContent(
      /Launch the Migration Wizard/i
    );
    fireEvent.click(screen.getByRole('button', { name: 'Launch PQ Migration Wizard' }));
    expect(onUpgradeToAgePq).toHaveBeenCalledTimes(1);
  });
});
