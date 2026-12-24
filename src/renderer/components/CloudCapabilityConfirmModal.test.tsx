import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import CloudCapabilityConfirmModal from './CloudCapabilityConfirmModal';
import CloudLocalityBadge from './CloudLocalityBadge';

describe('CloudCapabilityConfirmModal & CloudLocalityBadge', () => {
  const originalAi = window.ai;

  beforeEach(() => {
    window.ai = {
      getStatus: vi.fn(),
      listProviders: vi.fn(),
      getConfig: vi.fn(),
      updateConfig: vi.fn(),
      confirmCloudCapability: vi.fn().mockResolvedValue({}),
      revokeCloudCapability: vi.fn(),
      detectLocalRuntimes: vi.fn(),
      setCloudKey: vi.fn(),
      hasCloudKey: vi.fn(),
      clearCloudKey: vi.fn(),
      embed: vi.fn(),
      completeStructured: vi.fn(),
      startStream: vi.fn(),
      cancelStream: vi.fn(),
      onStreamEvent: vi.fn(() => () => {}),
    };
  });

  afterEach(() => {
    window.ai = originalAi;
  });

  it('renders non-secret fields, warning badge, and handles one-time confirm', async () => {
    const onCancel = vi.fn();
    const onConfirm = vi.fn();

    render(
      <CloudCapabilityConfirmModal
        open={true}
        capability="draft_policy"
        fieldsSent={['Entry path: api/github', 'Hostname: api.github.com', 'Metadata key names']}
        onCancel={onCancel}
        onConfirm={onConfirm}
      />
    );

    expect(screen.getByTestId('cloud-confirm-warning-badge')).toHaveTextContent(
      'Cloud · Tier-2 Sanitized'
    );
    expect(screen.getByText('Entry path: api/github')).toBeInTheDocument();
    expect(screen.getByText('Hostname: api.github.com')).toBeInTheDocument();
    expect(screen.getByText('Metadata key names')).toBeInTheDocument();

    const checkbox = screen.getByLabelText('Remember for this workflow');
    expect(checkbox).not.toBeChecked();

    fireEvent.click(screen.getByRole('button', { name: 'Send Sanitized Metadata' }));
    await waitFor(() => {
      expect(onConfirm).toHaveBeenCalledWith({ remember: false });
    });
    expect(window.ai?.confirmCloudCapability).not.toHaveBeenCalled();
    expect(onCancel).not.toHaveBeenCalled();
  });

  it('persists per-capability approval when "Remember for this workflow" is checked', async () => {
    const onCancel = vi.fn();
    const onConfirm = vi.fn();

    render(
      <CloudCapabilityConfirmModal
        open={true}
        capability="briefing_digest"
        onCancel={onCancel}
        onConfirm={onConfirm}
      />
    );

    fireEvent.click(screen.getByLabelText('Remember for this workflow'));
    fireEvent.click(screen.getByRole('button', { name: 'Send Sanitized Metadata' }));

    await waitFor(() => {
      expect(window.ai?.confirmCloudCapability).toHaveBeenCalledWith('briefing_digest');
      expect(onConfirm).toHaveBeenCalledWith({ remember: true });
    });
  });

  it('invokes onCancel without calling confirmCloudCapability', () => {
    const onCancel = vi.fn();
    const onConfirm = vi.fn();

    render(
      <CloudCapabilityConfirmModal
        open={true}
        capability="draft_policy"
        onCancel={onCancel}
        onConfirm={onConfirm}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onConfirm).not.toHaveBeenCalled();
    expect(window.ai?.confirmCloudCapability).not.toHaveBeenCalled();
  });

  it('renders CloudLocalityBadge only when cloudActive is true', () => {
    const { rerender } = render(<CloudLocalityBadge cloudActive={false} />);
    expect(screen.queryByTestId('cloud-locality-badge')).not.toBeInTheDocument();

    rerender(<CloudLocalityBadge cloudActive={true} />);
    expect(screen.getByTestId('cloud-locality-badge')).toHaveTextContent(
      'Cloud · Tier-2 Sanitized'
    );
  });
});
