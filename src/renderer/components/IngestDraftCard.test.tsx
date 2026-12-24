import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import IngestDraftCard, { isUnstructuredPasteInput } from './IngestDraftCard';
import type { IngestedEntryDraft } from '../../main/core/ai/types';

const sampleDraft: IngestedEntryDraft = {
  path: 'logins/acme.io/alice',
  type: 'login',
  tags: ['work', '2fa'],
  metadata: {
    url: 'https://acme.io/login',
    username: 'alice@acme.io',
    totp: 'otpauth://totp/Acme:alice@acme.io?secret=JBSWY3DPEHPK3PXP&issuer=Acme',
    expires_at: '2027-06-30',
  },
  body: 'Welcome to Acme!',
  confidence: 0.87,
  warnings: ['duplicate_domain_detected', 'contains_recovery_codes'],
};

describe('IngestDraftCard', () => {
  it('renders VoidSingularity gravitational-pull while parsing', () => {
    const onCancel = vi.fn();
    const { container } = render(
      <IngestDraftCard
        draft={null}
        isParsing={true}
        onApprove={vi.fn()}
        onCancel={onCancel}
      />
    );

    expect(screen.getByText(/Parsing locally in volatile RAM/i)).toBeInTheDocument();
    expect(container.querySelector('[data-variant="gravitational-pull"]')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it('displays editable fields, badges, TOTP/expiration metadata, and warnings', () => {
    render(
      <IngestDraftCard
        draft={sampleDraft}
        source="local-llm"
        onApprove={vi.fn()}
        onCancel={vi.fn()}
      />
    );

    expect(screen.getByText('Local LLM')).toBeInTheDocument();
    expect(screen.getByText('87% confidence')).toBeInTheDocument();
    expect(screen.getByText('duplicate_domain_detected')).toBeInTheDocument();
    expect(screen.getByText('contains_recovery_codes')).toBeInTheDocument();
    expect(screen.getByLabelText('Suggested path')).toHaveValue('logins/acme.io/alice');
    expect(screen.getByLabelText('Body')).toHaveValue('Welcome to Acme!');
    expect(screen.getByLabelText('Metadata value totp')).toHaveValue(sampleDraft.metadata.totp);
    expect(screen.getByLabelText('Metadata value expires_at')).toHaveValue('2027-06-30');
    expect(screen.getByText('TOTP')).toBeInTheDocument();
    expect(screen.getByText('EXP')).toBeInTheDocument();
  });

  it('shows Local Heuristic badge when source is heuristic and submits edited draft on Approve & Save', () => {
    const onApprove = vi.fn();
    const onCancel = vi.fn();

    render(
      <IngestDraftCard
        draft={sampleDraft}
        source="heuristic"
        onApprove={onApprove}
        onCancel={onCancel}
      />
    );

    expect(screen.getByText('Local Heuristic')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Suggested path'), {
      target: { value: 'logins/acme-prod/alice' },
    });

    // Add a new tag
    fireEvent.change(screen.getByLabelText('New tag'), {
      target: { value: 'Staging' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add tag' }));

    // Edit expiration metadata
    fireEvent.change(screen.getByLabelText('Metadata value expires_at'), {
      target: { value: '2028-01-01' },
    });

    // Edit body
    fireEvent.change(screen.getByLabelText('Body'), {
      target: { value: 'Updated onboarding notes' },
    });

    fireEvent.click(screen.getByRole('button', { name: /Approve & Save/i }));

    expect(onApprove).toHaveBeenCalledTimes(1);
    expect(onApprove).toHaveBeenCalledWith({
      path: 'logins/acme-prod/alice',
      type: 'login',
      tags: ['work', '2fa', 'staging'],
      metadata: {
        url: 'https://acme.io/login',
        username: 'alice@acme.io',
        totp: sampleDraft.metadata.totp,
        expires_at: '2028-01-01',
      },
      body: 'Updated onboarding notes',
      confidence: 0.87,
      warnings: ['duplicate_domain_detected', 'contains_recovery_codes'],
    });

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it('supports adding and removing metadata fields', () => {
    const onApprove = vi.fn();
    render(
      <IngestDraftCard
        draft={{ ...sampleDraft, metadata: { username: 'alice' } }}
        source="heuristic"
        onApprove={onApprove}
        onCancel={vi.fn()}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: 'Add field' }));
    fireEvent.change(screen.getByLabelText('Metadata key 2'), {
      target: { value: 'region' },
    });
    fireEvent.change(screen.getByLabelText('Metadata value region'), {
      target: { value: 'us-east-1' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Remove metadata username' }));
    fireEvent.click(screen.getByRole('button', { name: /Approve & Save/i }));

    expect(onApprove).toHaveBeenCalledWith(
      expect.objectContaining({
        metadata: { region: 'us-east-1' },
      })
    );
  });

  it('detects unstructured paste inputs while ignoring single-line searches', () => {
    expect(isUnstructuredPasteInput('github')).toBe(false);
    expect(isUnstructuredPasteInput('/new github.com alice')).toBe(false);
    expect(isUnstructuredPasteInput('OPENAI_API_KEY=sk-proj-1234567890abcdef')).toBe(true);
    expect(
      isUnstructuredPasteInput('otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub')
    ).toBe(true);
    expect(isUnstructuredPasteInput('SSID: Home\nPassword: SecretPass123')).toBe(true);
  });
});
