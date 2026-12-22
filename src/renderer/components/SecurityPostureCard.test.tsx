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
});
