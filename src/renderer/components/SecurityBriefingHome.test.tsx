import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import SecurityBriefingHome from './SecurityBriefingHome';
import type { SecurityBriefingSnapshot } from '../../main/core/ai/briefingService';

function makeSnapshot(overrides: Partial<SecurityBriefingSnapshot> = {}): SecurityBriefingSnapshot {
  const now = Date.now();
  return {
    generatedAt: new Date(now).toISOString(),
    windowHours: 24,
    aiEnabled: false,
    cloudActive: false,
    auditChainValid: true,
    digest: {
      headline: 'Blocked 1 host redirect',
      summary: 'Over the last 24 hours, Void logged 4 audit events: 2 broker calls, 1 blocked host redirect.',
      highlights: [
        '2 broker requests mediated without exposing plaintext.',
        'Blocked 1 host redirect outside allowed scopes.',
      ],
      source: 'deterministic',
      generatedAt: new Date(now).toISOString(),
      windowHours: 24,
      aiEnhanced: false,
      stats: {
        totalEvents: 4,
        brokerRequests: 2,
        brokerLeases: 1,
        blockedHostRedirects: 1,
        firewallIntercepts: 1,
        firewallSaves: 1,
        unusualParentProcesses: 0,
        policyDenials: 1,
        vaultReads: 0,
        vaultWrites: 0,
        voidDropEvents: 0,
      },
    },
    activeLeases: [
      {
        leaseId: 'lease-1',
        callerName: 'claude-code',
        callerPid: 1234,
        handle: 'void://default/api/openai',
        scope: 'http:api.openai.com',
        injectMode: 'http_header',
        grantedAt: now - 30_000,
        expiresAt: now + 270_000,
        remainingSeconds: 270,
        touchVerified: true,
      },
    ],
    actionQueue: [
      {
        id: 'a1',
        title: 'Rotate work/aws/prod (210d old)',
        description: 'High-blast-radius key needs rotation.',
        kind: 'rotate_key',
        severity: 'high',
        blastRadiusScore: 95,
        actionLabel: 'Inspect Secret',
        targetTab: 'vault',
        targetPath: 'work/aws/prod',
      },
      {
        id: 'a2',
        title: 'Upgrade classical keys to PQ age',
        description: 'Migrate remaining classical-only entries.',
        kind: 'upgrade_pq',
        severity: 'medium',
        blastRadiusScore: 76,
        actionLabel: 'Open Migration',
        targetTab: 'settings',
      },
      {
        id: 'a3',
        title: 'Review blocked agent event',
        description: 'Inspect blocked redirect in activity log.',
        kind: 'review_firewall',
        severity: 'high',
        blastRadiusScore: 84,
        actionLabel: 'View Activity',
        targetTab: 'audit',
      },
      {
        id: 'a4',
        title: 'Fourth item must never appear',
        description: 'Strictly capped at 3 items.',
        kind: 'promote_policy',
        severity: 'low',
        blastRadiusScore: 50,
        actionLabel: 'Open Vault',
        targetTab: 'vault',
      },
    ],
    ...overrides,
  };
}

describe('SecurityBriefingHome', () => {
  const onOpenVaultInspector = vi.fn();
  const onNavigateTab = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    window.ai = {
      getSecurityBriefing: vi.fn().mockResolvedValue(makeSnapshot()),
    } as any;
    window.broker = {
      listLeases: vi.fn().mockResolvedValue([]),
      revokeLease: vi.fn().mockResolvedValue(true),
    } as any;
  });

  it('renders deterministic digest, live lease strip, and caps action queue at 3 items', async () => {
    await act(async () => {
      render(
        <SecurityBriefingHome
          isDarkMode
          onOpenVaultInspector={onOpenVaultInspector}
          onNavigateTab={onNavigateTab}
        />
      );
    });

    expect(screen.getByText('Security Briefing')).toBeInTheDocument();
    expect(screen.getByText('Deterministic Summary')).toBeInTheDocument();
    expect(screen.getByText('Blocked 1 host redirect')).toBeInTheDocument();
    expect(screen.getByText('claude-code')).toBeInTheDocument();
    expect(screen.getByText('void://default/api/openai')).toBeInTheDocument();

    const actionItems = screen.getAllByTestId('briefing-action-item');
    expect(actionItems).toHaveLength(3);
    expect(screen.queryByText('Fourth item must never appear')).not.toBeInTheDocument();
  });

  it('revokes an active lease immediately with one click', async () => {
    await act(async () => {
      render(
        <SecurityBriefingHome
          isDarkMode
          onOpenVaultInspector={onOpenVaultInspector}
          onNavigateTab={onNavigateTab}
        />
      );
    });

    expect(screen.getByText('claude-code')).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Revoke lease for claude-code' }));
    });

    expect(window.broker!.revokeLease).toHaveBeenCalledWith('lease-1');
    expect(screen.queryByTestId('briefing-lease-row')).not.toBeInTheDocument();
    expect(screen.getByText('Revoked lease for claude-code.')).toBeInTheDocument();
  });

  it('shows Aurora Tide VoidSingularity while loading briefing digest', async () => {
    let resolveBriefing!: (snap: SecurityBriefingSnapshot) => void;
    window.ai = {
      getSecurityBriefing: vi.fn(
        () =>
          new Promise<SecurityBriefingSnapshot>((resolve) => {
            resolveBriefing = resolve;
          })
      ),
    } as any;

    render(
      <SecurityBriefingHome
        isDarkMode
        onOpenVaultInspector={onOpenVaultInspector}
        onNavigateTab={onNavigateTab}
      />
    );

    const singularities = screen.getAllByTestId('void-singularity');
    expect(singularities.length).toBeGreaterThan(0);
    expect(singularities[0]).toHaveAttribute('data-variant', 'aurora-tide');

    await act(async () => {
      resolveBriefing(makeSnapshot({ activeLeases: [] }));
    });

    expect(screen.getByText('Blocked 1 host redirect')).toBeInTheDocument();
  });

  it('wires quick navigation and action buttons cleanly', async () => {
    await act(async () => {
      render(
        <SecurityBriefingHome
          isDarkMode={false}
          onOpenVaultInspector={onOpenVaultInspector}
          onNavigateTab={onNavigateTab}
        />
      );
    });

    fireEvent.click(screen.getByRole('button', { name: 'Open Vault Inspector' }));
    expect(onOpenVaultInspector).toHaveBeenCalledWith({ persist: true });

    fireEvent.click(screen.getByRole('button', { name: 'Inspect Secret' }));
    expect(onOpenVaultInspector).toHaveBeenCalledWith({
      selectPath: 'work/aws/prod',
      persist: true,
    });

    fireEvent.click(screen.getByRole('button', { name: 'Open Migration' }));
    expect(onNavigateTab).toHaveBeenCalledWith('settings');

    fireEvent.click(screen.getByRole('button', { name: 'View Activity' }));
    expect(onNavigateTab).toHaveBeenCalledWith('audit');
  });
});
