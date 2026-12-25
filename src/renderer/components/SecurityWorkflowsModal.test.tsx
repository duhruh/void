import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import SecurityWorkflowsModal from './SecurityWorkflowsModal';

describe('SecurityWorkflowsModal', () => {
  const onNotify = vi.fn();
  const onClose = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
    window.workflows = {
      emailMigration: vi.fn().mockResolvedValue({
        target: 'old@example.com',
        normalizedTarget: 'old@example.com',
        newEmail: 'new@example.org',
        matchMode: 'email',
        generatedAt: 1700000000000,
        totalEntriesScanned: 5,
        totalMatched: 2,
        autoModified: false,
        phases: [
          {
            phase: 1,
            label: 'Identity & Recovery Anchors',
            blastRadius: 'critical',
            description: 'Update identity providers first.',
            items: [
              {
                id: 'email-mig-1',
                entryId: '1',
                path: 'identity/google',
                type: 'login',
                matchedValue: 'old@example.com',
                matchedField: 'metadata.username',
                phase: 1,
                blastRadius: 'critical',
                blastRadiusScore: 95,
                rationale: 'Identity anchor.',
                steps: ['Open provider'],
                completed: false,
              },
            ],
          },
          {
            phase: 2,
            label: 'Infrastructure & Developer Access',
            blastRadius: 'high',
            description: 'Update infra.',
            items: [],
          },
          {
            phase: 3,
            label: 'Work & Communications',
            blastRadius: 'medium',
            description: 'Update work.',
            items: [],
          },
          {
            phase: 4,
            label: 'Personal & Low-Impact Accounts',
            blastRadius: 'low',
            description: 'Update personal.',
            items: [
              {
                id: 'email-mig-2',
                entryId: '2',
                path: 'personal/blog',
                type: 'login',
                matchedValue: 'old@example.com',
                matchedField: 'metadata.username',
                phase: 4,
                blastRadius: 'low',
                blastRadiusScore: 25,
                rationale: 'Low-impact.',
                steps: ['Open provider'],
                completed: false,
              },
            ],
          },
        ],
        checklist: [],
      }),
      rotationCoach: vi.fn().mockResolvedValue({
        generatedAt: 1700000000000,
        autoModified: false,
        aiStatus: 'disabled',
        summary: {
          totalScanned: 4,
          flaggedCount: 1,
          reusedEntries: 1,
          reusedGroups: 1,
          staleOver90d: 1,
          staleOver180d: 1,
          classicalOnlyCount: 1,
        },
        recommendations: [
          {
            entryId: 'aws',
            path: 'cloud/aws-prod',
            type: 'api_credential',
            priority: 'critical',
            score: 95,
            deterministicScore: 95,
            ageDays: 210,
            reusedWithCount: 1,
            reusedWithPaths: ['personal/blog'],
            classicalOnlyHistory: true,
            signals: ['reused', 'age_over_180d', 'classical_only_history'],
            reasons: ['Password reused across 2 entries.'],
            aiRanked: false,
          },
        ],
      }),
      constraintPwgen: vi.fn(),
      askCryptoAdvisor: vi.fn(),
      runIncidentPanic: vi.fn().mockResolvedValue({
        executedAt: 1700000000000,
        compromisedSelector: 'lost-laptop',
        revokedLeaseCount: 2,
        revokedLeases: [],
        clipboardPurged: true,
        cachesPurged: true,
        affectedCredentials: [],
        rotationChecklist: [
          {
            entryId: 'aws',
            path: 'cloud/aws-prod',
            type: 'api_credential',
            priority: 'critical',
            score: 100,
            matchedBy: ['active_lease'],
            hadActiveLease: true,
            brokerable: true,
            action: 'Immediately revoke/rotate "cloud/aws-prod".',
          },
        ],
        warnings: [],
        aiUsed: false,
      }),
    };
  });

  it('runs Email Migration checklist without auto-modifying entries', async () => {
    render(
      <SecurityWorkflowsModal
        open={true}
        onClose={onClose}
        vaultId="default"
        vaultAlias="Personal"
        onNotify={onNotify}
      />
    );

    fireEvent.change(screen.getByLabelText(/Deprecated email or domain/i), {
      target: { value: 'old@example.com' },
    });
    fireEvent.change(screen.getByLabelText(/New email/i), {
      target: { value: 'new@example.org' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Build Checklist/i }));

    await waitFor(() => {
      expect(window.workflows?.emailMigration).toHaveBeenCalledWith({
        target: 'old@example.com',
        newEmail: 'new@example.org',
        vaultId: 'default',
      });
    });

    expect(await screen.findByText('identity/google')).toBeInTheDocument();
    expect(screen.getByText(/Phase 1: Identity & Recovery Anchors/i)).toBeInTheDocument();
    expect(screen.getByText('personal/blog')).toBeInTheDocument();
  });

  it('runs Rotation Coach and displays deterministic hygiene summary', async () => {
    render(
      <SecurityWorkflowsModal
        open={true}
        onClose={onClose}
        vaultId="default"
        onNotify={onNotify}
      />
    );

    fireEvent.click(screen.getByRole('tab', { name: /Rotation Coach/i }));
    fireEvent.click(screen.getByRole('button', { name: /Analyze Rotation Priority/i }));

    await waitFor(() => {
      expect(window.workflows?.rotationCoach).toHaveBeenCalledWith({
        vaultId: 'default',
        useAi: false,
      });
    });

    expect(await screen.findByText('cloud/aws-prod')).toBeInTheDocument();
    expect(screen.getByText(/critical \(95\)/i)).toBeInTheDocument();
  });

  it('requires arming confirmation before running Incident / Panic Mode', async () => {
    render(
      <SecurityWorkflowsModal
        open={true}
        onClose={onClose}
        vaultId="default"
        onNotify={onNotify}
      />
    );

    fireEvent.click(screen.getByRole('tab', { name: /Incident \/ Panic Mode/i }));
    fireEvent.change(screen.getByLabelText(/Compromised device/i), {
      target: { value: 'lost-laptop' },
    });

    fireEvent.click(screen.getByTestId('panic-arm-button'));
    expect(window.workflows?.runIncidentPanic).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('panic-confirm-button'));
    await waitFor(() => {
      expect(window.workflows?.runIncidentPanic).toHaveBeenCalledWith({
        compromisedSelector: 'lost-laptop',
        vaultId: 'default',
      });
    });

    expect(await screen.findByTestId('incident-panic-results')).toHaveTextContent(
      /Revoked 2 lease\(s\)/i
    );
    expect(screen.getByText('cloud/aws-prod')).toBeInTheDocument();
    expect(onNotify).toHaveBeenCalledWith(expect.stringContaining('2 broker lease'));
  });
});
