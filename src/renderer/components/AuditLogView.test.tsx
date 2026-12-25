import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import AuditLogView, { groupAuditEntries } from './AuditLogView';
import type { AuditLogEntry } from '../../main/gatekeeper/auditLog';

const sampleEntries: AuditLogEntry[] = [
  {
    timestamp: '2026-02-01T10:00:00.000Z',
    eventId: 'evt-1',
    prevHash: '0'.repeat(64),
    entryHash: 'a'.repeat(64),
    eventType: 'vault_read',
    caller: { id: 'dashboard', verified: true },
    targetHandle: 'void://personal/github',
    decision: 'approved',
    touchVerified: false,
  },
  {
    timestamp: '2026-02-01T10:05:00.000Z',
    eventId: 'evt-2',
    prevHash: 'a'.repeat(64),
    entryHash: 'b'.repeat(64),
    eventType: 'clipboard_copy',
    caller: { id: 'quick-access', verified: true },
    targetHandle: 'void://work/aws',
    decision: 'approved',
    touchVerified: true,
  },
  {
    timestamp: '2026-02-01T10:10:00.000Z',
    eventId: 'evt-3',
    prevHash: 'b'.repeat(64),
    entryHash: 'c'.repeat(64),
    eventType: 'policy_deny',
    caller: { id: 'untrusted-cli', verified: false },
    targetHandle: 'void://work/prod-db',
    decision: 'denied',
    touchVerified: false,
  },
];

describe('AuditLogView Component', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.audit = {
      query: vi.fn().mockResolvedValue(sampleEntries),
      verify: vi.fn().mockResolvedValue({
        valid: true,
        totalEntries: 3,
        lastHash: 'c'.repeat(64),
      }),
      export: vi.fn().mockResolvedValue({
        ok: true,
        filePath: '/tmp/void-audit-log-2026-02-01.jsonl',
        entryCount: 3,
        verification: { valid: true, totalEntries: 3, lastHash: 'c'.repeat(64) },
        exportedAt: '2026-02-01T10:15:00.000Z',
      }),
      rotate: vi.fn().mockResolvedValue({
        archivePath: '/tmp/audit-log.2026-02-01.jsonl',
        archiveFileName: 'audit-log.2026-02-01.jsonl',
        archivedEntries: 3,
        checkpointHash: 'd'.repeat(64),
        rotatedAt: '2026-02-01T10:15:00.000Z',
      }),
      getStats: vi.fn().mockResolvedValue({
        totalEntries: 3,
        fileSizeBytes: 1024,
        lastEventTimestamp: '2026-02-01T10:10:00.000Z',
        chainValid: true,
        lastHash: 'c'.repeat(64),
        filePath: '/tmp/audit-log.jsonl',
      }),
    };
  });

  it('renders verified chain badge and entries with hardware touch icon', async () => {
    await act(async () => {
      render(<AuditLogView />);
    });

    expect(screen.getByTestId('chain-integrity-badge')).toHaveTextContent(
      'Chain Verified (3 entries)'
    );
    expect(screen.getByText('void://personal/github')).toBeInTheDocument();
    expect(screen.getByText('void://work/aws')).toBeInTheDocument();
    expect(screen.getByText('void://work/prod-db')).toBeInTheDocument();
    expect(screen.getAllByTestId('touch-verified-icon')).toHaveLength(1);
  });

  it('renders red tampering badge and warning banner when chain verification fails', async () => {
    vi.mocked(window.audit!.verify).mockResolvedValue({
      valid: false,
      totalEntries: 1,
      firstInvalidLine: 2,
      reason: 'Entry hash mismatch: record contents were modified',
      lastHash: 'a'.repeat(64),
    });

    await act(async () => {
      render(<AuditLogView />);
    });

    expect(screen.getByTestId('chain-integrity-badge')).toHaveTextContent(
      'Tampering Detected at line 2'
    );
    expect(screen.getByTestId('tamper-warning-banner')).toHaveTextContent(
      'Entry hash mismatch'
    );
  });

  it('filters by event type, decision, search, and clears filters', async () => {
    await act(async () => {
      render(<AuditLogView />);
    });

    const eventSelect = screen.getByLabelText('Event Type');
    await act(async () => {
      fireEvent.change(eventSelect, { target: { value: 'policy_deny' } });
    });

    await waitFor(() => {
      expect(window.audit!.query).toHaveBeenCalledWith(
        expect.objectContaining({ eventType: 'policy_deny', newestFirst: true })
      );
    });

    const decisionSelect = screen.getByLabelText('Decision');
    await act(async () => {
      fireEvent.change(decisionSelect, { target: { value: 'denied' } });
    });

    await waitFor(() => {
      expect(window.audit!.query).toHaveBeenCalledWith(
        expect.objectContaining({ decision: 'denied' })
      );
    });

    const searchInput = screen.getByPlaceholderText('Search caller or target handle...');
    await act(async () => {
      fireEvent.change(searchInput, { target: { value: 'void://work/' } });
    });

    await waitFor(() => {
      expect(window.audit!.query).toHaveBeenCalledWith(
        expect.objectContaining({ targetHandle: 'void://work/' })
      );
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Clear Filters'));
    });

    expect((eventSelect as HTMLSelectElement).value).toBe('');
    expect((decisionSelect as HTMLSelectElement).value).toBe('');
    expect((searchInput as HTMLInputElement).value).toBe('');
  });

  it('exports JSONL and rotates log with confirmation dialog', async () => {
    await act(async () => {
      render(<AuditLogView />);
    });

    await act(async () => {
      fireEvent.click(screen.getByText('Export JSONL'));
    });

    expect(window.audit!.export).toHaveBeenCalledTimes(1);
    expect(await screen.findByText(/Exported 3 entries/i)).toBeInTheDocument();

    await act(async () => {
      fireEvent.click(screen.getByText('Rotate Log'));
    });

    expect(screen.getByText('Rotate Audit Log?')).toBeInTheDocument();
    expect(window.audit!.rotate).not.toHaveBeenCalled();

    const confirmButtons = screen.getAllByRole('button', { name: 'Rotate Log' });
    await act(async () => {
      fireEvent.click(confirmButtons[confirmButtons.length - 1]);
    });

    await waitFor(() => {
      expect(window.audit!.rotate).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByText(/Rotated 3 entries/i)).toBeInTheDocument();
  });

  it('supports one-click re-verify', async () => {
    await act(async () => {
      render(<AuditLogView />);
    });

    vi.mocked(window.audit!.verify).mockClear();
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Re-verify' }));
    });

    expect(window.audit!.verify).toHaveBeenCalledTimes(1);
    expect(await screen.findByText(/Hash chain verified across 3 entries/i)).toBeInTheDocument();
  });

  it('renders firewall intercept event and decision badges clearly', async () => {
    const firewallEntries: AuditLogEntry[] = [
      {
        timestamp: '2026-12-24T21:00:00.000Z',
        eventId: 'evt-fw-1',
        prevHash: '0'.repeat(64),
        entryHash: '1'.repeat(64),
        eventType: 'firewall_intercept',
        caller: { id: 'privacy-firewall', verified: true },
        targetHandle: 'void://work/openai',
        decision: 'redacted',
        touchVerified: false,
      },
      {
        timestamp: '2026-12-24T21:01:00.000Z',
        eventId: 'evt-fw-2',
        prevHash: '1'.repeat(64),
        entryHash: '2'.repeat(64),
        eventType: 'firewall_intercept',
        caller: { id: 'privacy-firewall', verified: true },
        targetHandle: 'void://work/stripe',
        decision: 'swapped',
        touchVerified: false,
      },
      {
        timestamp: '2026-12-24T21:02:00.000Z',
        eventId: 'evt-fw-3',
        prevHash: '2'.repeat(64),
        entryHash: '3'.repeat(64),
        eventType: 'firewall_intercept',
        caller: { id: 'privacy-firewall', verified: true },
        targetHandle: 'firewall://https://chatgpt.com',
        decision: 'allowed_once',
        touchVerified: false,
      },
      {
        timestamp: '2026-12-24T21:03:00.000Z',
        eventId: 'evt-fw-4',
        prevHash: '3'.repeat(64),
        entryHash: '4'.repeat(64),
        eventType: 'firewall_intercept',
        caller: { id: 'privacy-firewall', verified: true },
        targetHandle: 'void://work/slack',
        decision: 'allowlisted',
        touchVerified: false,
      },
    ];
    vi.mocked(window.audit!.query).mockResolvedValue(firewallEntries);

    await act(async () => {
      render(<AuditLogView />);
    });

    expect(screen.getAllByText('Firewall Intercept').length).toBeGreaterThanOrEqual(4);
    expect(screen.getAllByText('Redacted').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Swapped Handle').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Allowed Once').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Allowlisted').length).toBeGreaterThanOrEqual(1);
  });

  it('groups pinentry + vault_read + clipboard_copy into one expandable row with Touch badge', async () => {
    const groupedEntries: AuditLogEntry[] = [
      {
        timestamp: '2026-12-25T01:51:14.000Z',
        eventId: 'evt-copy',
        prevHash: '2'.repeat(64),
        entryHash: '3'.repeat(64),
        eventType: 'clipboard_copy',
        caller: { id: 'quick-access', verified: true },
        targetHandle: 'void://default/archive/homelab/pallet/deluge',
        decision: 'approved',
        touchVerified: true,
        metadata: { touchSource: 'yubikey-openpgp', touchPolicy: 'on' },
      },
      {
        timestamp: '2026-12-25T01:51:14.000Z',
        eventId: 'evt-read',
        prevHash: '1'.repeat(64),
        entryHash: '2'.repeat(64),
        eventType: 'vault_read',
        caller: { id: 'quick-access', verified: true },
        targetHandle: 'void://default/archive/homelab/pallet/deluge',
        decision: 'approved',
        touchVerified: true,
        metadata: { touchSource: 'yubikey-openpgp', touchPolicy: 'on' },
      },
      {
        timestamp: '2026-12-25T01:51:11.000Z',
        eventId: 'evt-pin',
        prevHash: '0'.repeat(64),
        entryHash: '1'.repeat(64),
        eventType: 'gatekeeper_prompt',
        caller: { id: 'pinentry-void.exe', verified: true },
        targetHandle: 'pinentry://getpin',
        decision: 'approved',
        touchVerified: false,
      },
    ];

    const grouped = groupAuditEntries(groupedEntries);
    expect(grouped).toHaveLength(1);
    expect(grouped[0].label).toBe('Quick Access Copy');
    expect(grouped[0].children).toHaveLength(3);
    expect(grouped[0].touchVerified).toBe(true);
    expect(grouped[0].touchTooltip).toContain('OpenPGP dec: on');

    vi.mocked(window.audit!.query).mockResolvedValue(groupedEntries);
    await act(async () => {
      render(<AuditLogView />);
    });

    expect(screen.getAllByTestId('audit-grouped-row')).toHaveLength(1);
    expect(screen.getByText('Quick Access Copy')).toBeInTheDocument();
    expect(screen.getByText('+3 steps')).toBeInTheDocument();
    expect(screen.getByTestId('touch-verified-chip')).toHaveTextContent('Touch ✓');

    // Expand sub-rows
    fireEvent.click(screen.getByTestId('audit-group-expand-btn'));
    expect(screen.getByTestId('audit-grouped-details')).toBeInTheDocument();
    expect(screen.getByText('pinentry://getpin')).toBeInTheDocument();

    // Turn grouping off -> all 3 atomic rows shown
    fireEvent.click(screen.getByLabelText('Group related actions'));
    expect(screen.getAllByTestId('audit-row')).toHaveLength(3);
  });
});
