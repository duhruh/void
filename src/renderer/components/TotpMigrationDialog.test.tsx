import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import TotpMigrationDialog, { suggestMatchingSecret } from './TotpMigrationDialog';

describe('suggestMatchingSecret', () => {
  it('matches issuer/domain instead of an unrelated domain that shares the same email', () => {
    const secrets = [
      'aaa.com/david@example.com',
      'amazon.com/default',
      'github.com/david@example.com',
    ];
    expect(
      suggestMatchingSecret(secrets, {
        secret: 'JBSWY3DPEHPK3PXP',
        issuer: 'Amazon',
        account: 'david@example.com',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        encoder: 'default',
      })
    ).toBe('amazon.com/default');
  });

  it('returns null when issuer is present and no secret matches it (even if email matches)', () => {
    const secrets = [
      'aaa.com/david@example.com',
      'github.com/david@example.com',
    ];
    expect(
      suggestMatchingSecret(secrets, {
        secret: 'JBSWY3DPEHPK3PXP',
        issuer: 'Stripe',
        account: 'david@example.com',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        encoder: 'default',
      })
    ).toBeNull();
  });

  it('uses email/account as a tie-breaker when multiple secrets match the issuer', () => {
    const secrets = [
      'amazon.com/work@co.com',
      'amazon.com/personal@me.com',
    ];
    expect(
      suggestMatchingSecret(secrets, {
        secret: 'JBSWY3DPEHPK3PXP',
        issuer: 'Amazon',
        account: 'personal@me.com',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        encoder: 'default',
      })
    ).toBe('amazon.com/personal@me.com');
  });
});

describe('TotpMigrationDialog state persistence across live-code ticks', () => {
  const amazonUri =
    'otpauth://totp/Amazon:david%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Amazon&algorithm=SHA1&digits=6&period=30';
  const secrets = [
    'aaa.com/david@example.com',
    'amazon.com/default',
    'github.com/david@example.com',
  ];

  beforeEach(() => {
    vi.useFakeTimers();
    let tickCount = 0;

    window.totp = {
      parse: vi.fn().mockResolvedValue({
        secret: 'JBSWY3DPEHPK3PXP',
        issuer: 'Amazon',
        account: 'david@example.com',
        algorithm: 'SHA1',
        digits: 6,
        period: 30,
        encoder: 'default',
      }),
      buildUri: vi.fn().mockResolvedValue(amazonUri),
      generate: vi.fn().mockImplementation(async () => {
        tickCount += 1;
        return {
          code: String(100000 + tickCount),
          formattedCode: `100 00${tickCount % 10}`,
          nextCode: '200000',
          remainingSeconds: Math.max(1, 30 - tickCount),
          period: 30,
          config: {
            secret: 'JBSWY3DPEHPK3PXP',
            issuer: 'Amazon',
            account: 'david@example.com',
            algorithm: 'SHA1',
            digits: 6,
            period: 30,
            encoder: 'default',
          },
          isWeakAlgorithm: false,
        };
      }),
      generateQr: vi.fn(),
      decodeMigration: vi.fn().mockResolvedValue({
        version: 1,
        batchSize: 1,
        batchIndex: 0,
        batchId: 1,
        entries: [
          {
            uri: amazonUri,
            config: {
              secret: 'JBSWY3DPEHPK3PXP',
              issuer: 'Amazon',
              account: 'david@example.com',
              algorithm: 'SHA1',
              digits: 6,
              period: 30,
              encoder: 'default',
            },
          },
        ],
        skippedHotp: [],
      }),
      encodeMigration: vi.fn(),
      copyCodeForSecret: vi.fn(),
    } as any;

    window.gopass = {
      showSecret: vi.fn().mockResolvedValue({
        password: 'amz-password',
        metadata: { username: 'david@example.com' },
        rawBody: '',
      }),
      insertSecret: vi.fn().mockResolvedValue(undefined),
    } as any;
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  it('preserves user action and path edits across 1-second live TOTP ticks while still updating the code', async () => {
    const onImported = vi.fn().mockResolvedValue(undefined);
    await act(async () => {
      render(
        <TotpMigrationDialog
          open={true}
          onClose={vi.fn()}
          secrets={secrets}
          onImported={onImported}
        />
      );
    });

    // Decode migration URI
    const uriInput = screen.getByLabelText(/Paste otpauth-migration/i);
    await act(async () => {
      fireEvent.change(uriInput, { target: { value: 'otpauth-migration://offline?data=MOCK' } });
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Decode' }));
    });

    // Initial auto-match should select amazon.com/default (NOT aaa.com)
    const attachInput = screen.getByLabelText('Existing secret path') as HTMLInputElement;
    expect(attachInput.value).toBe('amazon.com/default');

    // Switch action from "Attach to existing" -> "Create new secret"
    const actionSelect = screen.getByDisplayValue('attach');
    await act(async () => {
      fireEvent.change(actionSelect, { target: { value: 'create' } });
    });

    const newPathInput = screen.getByLabelText('New secret path') as HTMLInputElement;
    await act(async () => {
      fireEvent.change(newPathInput, { target: { value: 'shopping/amazon-2fa' } });
    });

    // Advance past 3 live-code refresh ticks
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3200);
    });

    // Action and edited create path MUST still be preserved!
    expect((screen.getByLabelText('New secret path') as HTMLInputElement).value).toBe('shopping/amazon-2fa');
    // Live code should have ticked forward from tick 1
    expect(screen.getByText(/100 004/)).toBeInTheDocument();

    // Switch back to "Attach to existing" and verify attachPath kept amazon.com/default
    await act(async () => {
      fireEvent.change(screen.getByDisplayValue('create'), { target: { value: 'attach' } });
    });
    expect((screen.getByLabelText('Existing secret path') as HTMLInputElement).value).toBe('amazon.com/default');

    // Change attach selection to github.com/david@example.com via Autocomplete
    const acInput = screen.getByLabelText('Existing secret path');
    await act(async () => {
      fireEvent.mouseDown(acInput);
    });
    await act(async () => {
      fireEvent.click(screen.getByRole('option', { name: 'github.com/david@example.com' }));
    });

    // Advance past 2 more live-code ticks
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2200);
    });

    // Selected attach path MUST remain github.com/david@example.com and be committed on Import
    expect((screen.getByLabelText('Existing secret path') as HTMLInputElement).value).toBe(
      'github.com/david@example.com'
    );

    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: /Import Selected \(1\)/i }));
    });

    expect(window.gopass.showSecret).toHaveBeenCalledWith('github.com/david@example.com');
    expect(window.gopass.insertSecret).toHaveBeenCalledWith(
      'github.com/david@example.com',
      'amz-password',
      { username: 'david@example.com' },
      '',
      amazonUri
    );
    expect(onImported).toHaveBeenCalledTimes(1);
  });

  it('closes cleanly via Close button, while webcam scanning is active, and on Escape', async () => {
    const onClose = vi.fn();
    render(
      <TotpMigrationDialog
        open
        onClose={onClose}
        secrets={secrets}
        onImported={vi.fn()}
      />
    );

    // Close button
    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalledTimes(1);

    // Toggle webcam scanning on, then close cleanly without throwing ReferenceError
    const scanBtn = screen.getByRole('button', { name: /Scan with Webcam/i });
    fireEvent.click(scanBtn);
    expect(screen.getByRole('button', { name: /Stop Webcam/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalledTimes(2);
    expect(screen.getByRole('button', { name: /Scan with Webcam/i })).toBeInTheDocument();

    // Escape key on dialog
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape', code: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(3);
  });
});
