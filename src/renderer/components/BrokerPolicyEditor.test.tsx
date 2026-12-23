import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import BrokerPolicyEditor from './BrokerPolicyEditor';
import type { CanonicalBrokerPolicy } from '../../main/broker/types';

describe('BrokerPolicyEditor', () => {
  const defaultPolicy: CanonicalBrokerPolicy = {
    brokerable: false,
    allow_raw_read: false,
    allowed_hosts: [],
    inject_mode: 'http_header',
    header_template: 'Authorization: Bearer {{secret}}',
    require_touch: true,
    max_lease_seconds: 600,
  };

  let mockBroker: {
    getPolicy: ReturnType<typeof vi.fn>;
    setPolicy: ReturnType<typeof vi.fn>;
    deletePolicy: ReturnType<typeof vi.fn>;
    listBrokerable: ReturnType<typeof vi.fn>;
    listLeases: ReturnType<typeof vi.fn>;
    revokeLease: ReturnType<typeof vi.fn>;
    revokeAllLeases: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    mockBroker = {
      getPolicy: vi.fn().mockResolvedValue({ ...defaultPolicy }),
      setPolicy: vi.fn().mockImplementation(async (_handle, policy) => ({
        ...defaultPolicy,
        ...policy,
      })),
      deletePolicy: vi.fn().mockResolvedValue(true),
      listBrokerable: vi.fn().mockResolvedValue([]),
      listLeases: vi.fn().mockResolvedValue([]),
      revokeLease: vi.fn().mockResolvedValue(false),
      revokeAllLeases: vi.fn().mockResolvedValue(0),
    };
    window.broker = mockBroker;
  });

  it('renders nothing when window.broker is unavailable', () => {
    window.broker = undefined;
    const { container } = render(<BrokerPolicyEditor handle="void://gopass/api/openai" />);
    expect(container.firstChild).toBeNull();
  });

  it('shows default-deny chip, expands editor, adds host, blocks bare wildcard, and saves policy', async () => {
    const onNotify = vi.fn();
    render(<BrokerPolicyEditor handle="void://gopass/api/openai" onNotify={onNotify} />);

    await waitFor(() => {
      expect(mockBroker.getPolicy).toHaveBeenCalledWith('void://gopass/api/openai');
    });

    expect(screen.getByTestId('broker-policy-status-chip')).toHaveTextContent('Default Deny');

    // Expand panel
    fireEvent.click(screen.getByText('Agent Broker Policy'));

    // Toggle brokerable
    fireEvent.click(screen.getByLabelText('Allow agent brokering'));

    // Attempt bare wildcard -> rejected inline
    const hostInput = screen.getByPlaceholderText('api.openai.com');
    fireEvent.change(hostInput, { target: { value: '*' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    expect(screen.getByTestId('broker-policy-error')).toHaveTextContent('Bare wildcard');

    // Add valid exact host
    fireEvent.change(hostInput, { target: { value: 'api.openai.com' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add' }));
    expect(screen.getByText('api.openai.com')).toBeInTheDocument();

    // Save
    fireEvent.click(screen.getByRole('button', { name: 'Save Policy' }));
    await waitFor(() => {
      expect(mockBroker.setPolicy).toHaveBeenCalledWith(
        'void://gopass/api/openai',
        expect.objectContaining({
          brokerable: true,
          allowed_hosts: ['api.openai.com'],
          inject_mode: 'http_header',
          require_touch: true,
          max_lease_seconds: 600,
        })
      );
    });
    expect(screen.getByTestId('broker-policy-status-chip')).toHaveTextContent('Brokerable');
    expect(screen.getByTestId('broker-policy-saved')).toBeInTheDocument();
    expect(onNotify).toHaveBeenCalledWith('Broker policy saved');
  });

  it('gates allow_raw_read behind an explicit risk acknowledgement switch', async () => {
    render(<BrokerPolicyEditor handle="void://gopass/api/raw" />);
    await waitFor(() => expect(mockBroker.getPolicy).toHaveBeenCalled());

    fireEvent.click(screen.getByText('Agent Broker Policy'));
    fireEvent.click(screen.getByLabelText('Allow raw secret read'));

    expect(screen.getByTestId('raw-read-warning')).toBeInTheDocument();
    const saveButton = screen.getByRole('button', { name: 'Save Policy' });
    expect(saveButton).toBeDisabled();

    fireEvent.click(screen.getByLabelText('Acknowledge raw read risk'));
    expect(saveButton).not.toBeDisabled();
  });

  it('resets policy to default-deny via deletePolicy', async () => {
    mockBroker.getPolicy.mockResolvedValue({
      ...defaultPolicy,
      brokerable: true,
      allowed_hosts: ['api.github.com'],
    });

    render(<BrokerPolicyEditor handle="void://gopass/api/github" />);
    await waitFor(() => {
      expect(screen.getByTestId('broker-policy-status-chip')).toHaveTextContent('Brokerable');
    });

    fireEvent.click(screen.getByText('Agent Broker Policy'));
    fireEvent.click(screen.getByRole('button', { name: 'Reset Default Deny' }));

    await waitFor(() => {
      expect(mockBroker.deletePolicy).toHaveBeenCalledWith('void://gopass/api/github');
    });
    expect(screen.getByTestId('broker-policy-status-chip')).toHaveTextContent('Default Deny');
  });
});
