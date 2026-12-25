import '@testing-library/jest-dom';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import DropAnythingModal, { MAX_DROP_ANYTHING_FILE_BYTES } from './DropAnythingModal';

describe('DropAnythingModal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (window as any).ai = {
      ingestParse: vi.fn().mockResolvedValue({
        sessionId: 'sess-123',
        source: 'heuristic',
        draft: {
          type: 'api_credential',
          path: 'api/stripe',
          secret: 'sk_test_1234567890abcdef',
          metadata: { STRIPE_KEY: 'sk_test_1234567890abcdef' },
          tags: [],
          warnings: [],
          confidence: 0.92,
        },
      }),
      ingestApprove: vi.fn().mockResolvedValue({ path: 'api/stripe' }),
      ingestCancel: vi.fn().mockResolvedValue(true),
    };
  });

  it('shows local RAM trust badge and parses pasted content into IngestDraftCard', async () => {
    const onSecretSaved = vi.fn();
    render(
      <DropAnythingModal
        open
        onClose={vi.fn()}
        secrets={['github/main']}
        defaultVaultId="default"
        isDarkMode
        onSecretSaved={onSecretSaved}
      />
    );

    expect(screen.getByTestId('drop-anything-trust-pill')).toHaveTextContent(
      '100% Local RAM — never leaves your device'
    );
    expect(screen.getByText('Nothing is saved until you review and confirm.')).toBeInTheDocument();

    const textarea = screen.getByTestId('drop-anything-textarea');
    fireEvent.change(textarea, {
      target: { value: 'STRIPE_KEY=sk_test_1234567890abcdef' },
    });

    fireEvent.click(screen.getByTestId('drop-anything-analyze-btn'));

    await waitFor(() => {
      expect(window.ai!.ingestParse).toHaveBeenCalledWith(
        'STRIPE_KEY=sk_test_1234567890abcdef',
        ['github/main'],
        'default'
      );
    });

    const saveBtn = await screen.findByRole('button', { name: /save|approve/i });
    fireEvent.click(saveBtn);

    await waitFor(() => {
      expect(window.ai!.ingestApprove).toHaveBeenCalledWith(
        'sess-123',
        expect.objectContaining({ path: 'api/stripe' }),
        'default'
      );
    });

    expect(await screen.findByTestId('drop-anything-saved-banner')).toHaveTextContent(
      'Encrypted & saved to "api/stripe"'
    );
    expect(onSecretSaved).toHaveBeenCalledWith('api/stripe');
  });

  it('scrubs active RAM session when closed while reviewing a draft', async () => {
    const onClose = vi.fn();
    render(
      <DropAnythingModal
        open
        onClose={onClose}
        secrets={[]}
        isDarkMode
      />
    );

    fireEvent.change(screen.getByTestId('drop-anything-textarea'), {
      target: { value: 'OPENAI_API_KEY=sk-1234567890abcdefghijklmnop' },
    });
    fireEvent.click(screen.getByTestId('drop-anything-analyze-btn'));

    await screen.findByRole('button', { name: /save|approve/i });

    fireEvent.click(screen.getByRole('button', { name: 'Close Import dialog' }));

    expect(window.ai!.ingestCancel).toHaveBeenCalledWith('sess-123');
    expect(onClose).toHaveBeenCalled();
  });

  it('rejects oversized dropped files cleanly', async () => {
    render(
      <DropAnythingModal
        open
        onClose={vi.fn()}
        secrets={[]}
        isDarkMode
      />
    );

    const bigFile = new File(['x'.repeat(MAX_DROP_ANYTHING_FILE_BYTES + 10)], 'huge.env', {
      type: 'text/plain',
    });
    fireEvent.drop(screen.getByTestId('drop-anything-dropzone'), {
      dataTransfer: { files: [bigFile], getData: () => '' },
    });

    expect(await screen.findByTestId('drop-anything-error')).toHaveTextContent(
      /too large/i
    );
    expect(window.ai!.ingestParse).not.toHaveBeenCalled();
  });

  it('switches to Repo Onboarding tab without requiring Developer Mode', () => {
    render(
      <DropAnythingModal
        open
        onClose={vi.fn()}
        secrets={[]}
        isDarkMode
      />
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Scan a Project Repo (.env)' }));
    expect(screen.getByTestId('drop-anything-repo-panel')).toBeInTheDocument();
    expect(screen.getByTestId('drop-anything-launch-repo-wizard')).toBeInTheDocument();
  });
});
