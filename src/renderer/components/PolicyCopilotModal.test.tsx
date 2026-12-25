import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import PolicyCopilotModal from './PolicyCopilotModal';
import type { DraftBrokerPolicyResult } from '../../main/core/ai/policyCopilot';

describe('PolicyCopilotModal', () => {
  const sampleDraftResult: DraftBrokerPolicyResult = {
    draft: {
      brokerable: true,
      allow_raw_read: false,
      allowed_hosts: ['api.github.com'],
      inject_mode: 'http_header',
      header_template: 'Authorization: Bearer {{secret}}',
      require_touch: true,
      max_lease_seconds: 600,
    },
    source: 'prefix',
    recognizedProvider: {
      providerId: 'github',
      providerLabel: 'GitHub Personal Access Token (Classic)',
      matchedPrefix: 'ghp_',
    },
    rationale: 'Matched GitHub Personal Access Token (Classic) (ghp_).',
    validation: {
      valid: true,
      normalized: {
        brokerable: true,
        allow_raw_read: false,
        allowed_hosts: ['api.github.com'],
        inject_mode: 'http_header',
        header_template: 'Authorization: Bearer {{secret}}',
        require_touch: true,
        max_lease_seconds: 600,
      },
      issues: [],
      errors: [],
      warnings: [],
    },
    rejectedIssues: [],
    aiStatus: 'disabled',
    cloudActive: false,
    docsScrubbedCount: 0,
  };

  let draftBrokerPolicy: ReturnType<typeof vi.fn>;
  let getStatus: ReturnType<typeof vi.fn>;
  let confirmCloudCapability: ReturnType<typeof vi.fn>;
  let setPolicy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    draftBrokerPolicy = vi.fn().mockResolvedValue(sampleDraftResult);
    getStatus = vi.fn().mockResolvedValue({
      enabled: false,
      activeTier1ProviderId: 'disabled',
      activeTier2ProviderId: 'disabled',
      cloudActive: false,
      providers: [],
    });
    confirmCloudCapability = vi.fn().mockResolvedValue({});
    setPolicy = vi.fn();

    window.ai = {
      ...(window.ai as any),
      getStatus,
      draftBrokerPolicy,
      confirmCloudCapability,
    };
    window.broker = {
      ...(window.broker as any),
      setPolicy,
    };
  });

  it('drafts from prefix, requires explicit human review checkbox, and never auto-persists', async () => {
    const onApply = vi.fn();
    const onClose = vi.fn();

    render(
      <PolicyCopilotModal
        open
        handle="void://gopass/api/github"
        onClose={onClose}
        onApply={onApply}
      />
    );

    fireEvent.change(screen.getByLabelText('Token prefix'), {
      target: { value: 'ghp_' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Draft Policy' }));

    await waitFor(() => {
      expect(draftBrokerPolicy).toHaveBeenCalledWith({
        handle: 'void://gopass/api/github',
        tokenPrefix: 'ghp_',
        docsSnippet: '',
      });
    });

    expect(screen.getByTestId('policy-copilot-provider-chip')).toHaveTextContent('ghp_');
    expect(screen.getByTestId('policy-copilot-source-chip')).toHaveTextContent('Local Prefix');

    const applyButton = screen.getByRole('button', { name: 'Apply Draft to Editor' });
    expect(applyButton).toBeDisabled();
    expect(setPolicy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByLabelText('I reviewed this least-privilege policy draft'));
    expect(applyButton).not.toBeDisabled();

    fireEvent.click(applyButton);
    expect(onApply).toHaveBeenCalledWith(sampleDraftResult.draft);
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(setPolicy).not.toHaveBeenCalled();
  });

  it('blocks applying edited JSON that introduces wildcard "*", allow_raw_read: true, or malformed headers', async () => {
    const onApply = vi.fn();
    render(
      <PolicyCopilotModal
        open
        handle="void://gopass/api/github"
        onClose={vi.fn()}
        onApply={onApply}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: 'Draft Policy' }));
    await waitFor(() => {
      expect(screen.getByTestId('policy-copilot-json-input')).toBeInTheDocument();
    });

    const jsonInput = screen.getByTestId('policy-copilot-json-input');
    fireEvent.change(jsonInput, {
      target: {
        value: JSON.stringify({
          brokerable: true,
          allow_raw_read: true,
          allowed_hosts: ['*'],
          inject_mode: 'http_header',
          header_template: 'BadHeaderNoColon',
          require_touch: true,
          max_lease_seconds: 600,
        }),
      },
    });

    expect(screen.getByTestId('policy-copilot-validation-errors')).toHaveTextContent(
      'RAW_READ_REJECTED'
    );
    expect(screen.getByTestId('policy-copilot-validation-errors')).toHaveTextContent(
      'WILDCARD_HOST_REJECTED'
    );
    expect(screen.getByTestId('policy-copilot-validation-errors')).toHaveTextContent(
      'MALFORMED_HEADER_TEMPLATE'
    );
    expect(screen.getByRole('button', { name: 'Apply Draft to Editor' })).toBeDisabled();
    expect(onApply).not.toHaveBeenCalled();
  });

  it('displays CloudLocalityBadge and CloudCapabilityConfirmModal on CLOUD_CONFIRMATION_REQUIRED', async () => {
    draftBrokerPolicy
      .mockResolvedValueOnce({
        ...sampleDraftResult,
        cloudActive: true,
        aiStatus: 'cloud_confirmation_required',
        aiErrorCode: 'CLOUD_CONFIRMATION_REQUIRED',
        aiErrorMessage: 'Cloud metadata AI requires first-use confirmation for draft_policy.',
      })
      .mockResolvedValueOnce({
        ...sampleDraftResult,
        cloudActive: true,
        source: 'hybrid',
        aiStatus: 'used',
      });

    render(
      <PolicyCopilotModal
        open
        handle="void://gopass/api/github"
        onClose={vi.fn()}
        onApply={vi.fn()}
      />
    );

    fireEvent.change(screen.getByLabelText('Token prefix'), {
      target: { value: 'ghp_' },
    });
    fireEvent.change(screen.getByLabelText('API docs snippet'), {
      target: { value: 'POST https://api.github.com/graphql' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Draft Policy' }));

    await waitFor(() => {
      expect(screen.getByTestId('policy-copilot-cloud-confirm-banner')).toBeInTheDocument();
    });
    expect(screen.getByTestId('cloud-locality-badge')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Confirm Cloud Drafting' }));
    expect(screen.getByTestId('cloud-capability-confirm-modal')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Send Sanitized Metadata' }));
    await waitFor(() => {
      expect(draftBrokerPolicy).toHaveBeenCalledTimes(2);
    });
    expect(draftBrokerPolicy).toHaveBeenLastCalledWith({
      handle: 'void://gopass/api/github',
      tokenPrefix: 'ghp_',
      docsSnippet: 'POST https://api.github.com/graphql',
      allowCloud: true,
    });
    expect(screen.getByTestId('policy-copilot-source-chip')).toHaveTextContent(
      'Hybrid (Prefix + AI)'
    );
  });

  it('shows rejected AI draft alert when main process strips unsafe fields', async () => {
    draftBrokerPolicy.mockResolvedValueOnce({
      ...sampleDraftResult,
      source: 'hybrid',
      aiStatus: 'used',
      rejectedIssues: [
        {
          code: 'WILDCARD_HOST_REJECTED',
          field: 'allowed_hosts',
          severity: 'error',
          message: 'Rejected host "*": bare wildcard is not allowed.',
        },
      ],
    });

    render(
      <PolicyCopilotModal
        open
        handle="void://gopass/api/github"
        onClose={vi.fn()}
        onApply={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: 'Draft Policy' }));
    await waitFor(() => {
      expect(screen.getByTestId('policy-copilot-rejected-alert')).toBeInTheDocument();
    });
    expect(screen.getByTestId('policy-copilot-rejected-alert')).toHaveTextContent(
      'WILDCARD_HOST_REJECTED'
    );
  });
});
