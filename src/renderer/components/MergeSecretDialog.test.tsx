import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import MergeSecretDialog from './MergeSecretDialog';
import type { MergeSecretPayload, SecretData } from '../../main/gopass';

const OTP_URI_1 = 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
const OTP_URI_2 = 'otpauth://totp/GitHub:work?secret=DIFFERENTSECRET&issuer=GitHub';

async function selectAutocompleteOption(labelRegex: RegExp, optionText: string) {
  const input = screen.getByLabelText(labelRegex);
  fireEvent.mouseDown(input);
  const option = await screen.findByRole('option', { name: optionText });
  fireEvent.click(option);
}

describe('MergeSecretDialog Component (v3.3.10)', () => {
  const secrets = [
    'websites/github.com/alice',
    'totp/github/alice',
    'personal/banking/chase',
    'docs/key.pdf',
  ];

  const secretMap: Record<string, SecretData> = {
    'websites/github.com/alice': {
      password: 'account-password',
      metadata: { username: 'alice', url: 'https://github.com' },
      rawBody: '',
    },
    'totp/github/alice': {
      password: '',
      metadata: { username: 'alice' },
      rawBody: '',
      totpUri: OTP_URI_1,
    },
    'personal/banking/chase': {
      password: 'bank-password',
      metadata: { username: 'alice-bank' },
      rawBody: '',
      totpUri: OTP_URI_2,
    },
    'docs/key.pdf': {
      password: '[Void Secure File]',
      metadata: { 'Content-Disposition': 'attachment; filename="key.pdf"' },
      rawBody: '',
    },
  };

  let loadSecret: ReturnType<typeof vi.fn>;
  let executeMerge: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    vi.clearAllMocks();
    loadSecret = vi.fn().mockImplementation(async (p: string) => secretMap[p]);
    executeMerge = vi.fn().mockImplementation(async (payload: MergeSecretPayload) => ({
      destinationPath: payload.destinationPath,
      sourcePath: payload.sourcePath,
      deletedSource: payload.deleteSource,
    }));
  });

  it('auto-attaches totpUri from an OTP-only entry into an account secret', async () => {
    const onMerged = vi.fn();
    const onClose = vi.fn();

    render(
      <MergeSecretDialog
        open={true}
        onClose={onClose}
        secrets={secrets}
        initialDestinationPath="websites/github.com/alice"
        loadSecret={loadSecret}
        executeMerge={executeMerge}
        onMerged={onMerged}
      />
    );

    await selectAutocompleteOption(/Merge from \(Source\)/i, 'totp/github/alice');

    expect(await screen.findByText(/Attached 2FA \/ TOTP token from source/i)).toBeInTheDocument();
    expect(screen.queryByText('Resolve Conflicts')).not.toBeInTheDocument();
    expect(screen.getByText('+ Added')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Merge Secrets/i }));

    await waitFor(() => {
      expect(executeMerge).toHaveBeenCalledWith({
        destinationPath: 'websites/github.com/alice',
        sourcePath: 'totp/github/alice',
        password: 'account-password',
        metadata: {
          username: 'alice',
          url: 'https://github.com',
        },
        rawBody: '',
        totpUri: OTP_URI_1,
        deleteSource: true,
      });
    });

    expect(onMerged).toHaveBeenCalledWith(
      {
        destinationPath: 'websites/github.com/alice',
        sourcePath: 'totp/github/alice',
        deletedSource: true,
      },
      expect.objectContaining({ totpUri: OTP_URI_1 })
    );
    expect(onClose).toHaveBeenCalled();
  });

  it('suggests swapping when destination is OTP-only and swaps when clicked', async () => {
    render(
      <MergeSecretDialog
        open={true}
        onClose={vi.fn()}
        secrets={secrets}
        initialDestinationPath="totp/github/alice"
        loadSecret={loadSecret}
        executeMerge={executeMerge}
        onMerged={vi.fn()}
      />
    );

    await selectAutocompleteOption(/Merge from \(Source\)/i, 'websites/github.com/alice');

    expect(await screen.findByText(/only holds an OTP token/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /^Swap$/i }));

    await waitFor(() => {
      expect(screen.getByLabelText(/Keep \(Destination\)/i)).toHaveValue('websites/github.com/alice');
      expect(screen.getByLabelText(/Merge from \(Source\)/i)).toHaveValue('totp/github/alice');
    });
    expect(screen.queryByText(/only holds an OTP token/i)).not.toBeInTheDocument();
  });

  it('shows password, TOTP, and metadata conflicts and respects deleteSource toggle', async () => {
    secretMap['websites/github.com/alice'] = {
      ...secretMap['websites/github.com/alice'],
      totpUri: OTP_URI_1,
    };

    render(
      <MergeSecretDialog
        open={true}
        onClose={vi.fn()}
        secrets={secrets}
        initialDestinationPath="websites/github.com/alice"
        initialSourcePath="personal/banking/chase"
        loadSecret={loadSecret}
        executeMerge={executeMerge}
        onMerged={vi.fn()}
      />
    );

    expect(await screen.findByText('Resolve Conflicts')).toBeInTheDocument();
    expect(screen.getByText(/2FA \/ TOTP Token/i)).toBeInTheDocument();
    expect(screen.getByText(/Metadata field: username/i)).toBeInTheDocument();

    fireEvent.click(screen.getByText(/Source: GitHub:work/i));
    fireEvent.click(screen.getByText(/Source: alice-bank/i));

    const deleteCheckbox = screen.getByRole('checkbox', { name: /Delete personal\/banking\/chase after merging/i });
    fireEvent.click(deleteCheckbox);

    fireEvent.click(screen.getByRole('button', { name: /Merge Secrets/i }));

    await waitFor(() => {
      expect(executeMerge).toHaveBeenCalledWith(
        expect.objectContaining({
          destinationPath: 'websites/github.com/alice',
          sourcePath: 'personal/banking/chase',
          password: 'account-password',
          totpUri: OTP_URI_2,
          metadata: expect.objectContaining({ username: 'alice-bank' }),
          deleteSource: false,
        })
      );
    });
  });

  it('blocks merging when a binary file secret is selected', async () => {
    render(
      <MergeSecretDialog
        open={true}
        onClose={vi.fn()}
        secrets={secrets}
        initialDestinationPath="websites/github.com/alice"
        loadSecret={loadSecret}
        executeMerge={executeMerge}
        onMerged={vi.fn()}
      />
    );

    await selectAutocompleteOption(/Merge from \(Source\)/i, 'docs/key.pdf');

    expect(await screen.findByText(/binary file secret and cannot be merged/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Merge Secrets/i })).toBeDisabled();
  });
});
