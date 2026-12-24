import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, act } from '@testing-library/react';
import '@testing-library/jest-dom';
import TotpCard from './TotpCard';

describe('TotpCard Component', () => {
  const sampleUri =
    'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30';
  const sampleConfig = {
    secret: 'JBSWY3DPEHPK3PXP',
    issuer: 'GitHub',
    account: 'alice',
    algorithm: 'SHA1' as const,
    digits: 6,
    period: 30,
    encoder: 'default' as const,
  };

  beforeEach(() => {
    vi.clearAllMocks();
    window.totp = {
      parse: vi.fn().mockResolvedValue(sampleConfig),
      buildUri: vi.fn().mockResolvedValue(sampleUri),
      generate: vi.fn().mockResolvedValue({
        code: '482910',
        formattedCode: '482 910',
        nextCode: '111222',
        remainingSeconds: 18,
        period: 30,
        config: sampleConfig,
        isWeakAlgorithm: false,
      }),
      generateQr: vi.fn().mockResolvedValue('data:image/png;base64,fakeqr'),
      decodeMigration: vi.fn(),
      encodeMigration: vi.fn(),
      copyCodeForSecret: vi.fn(),
    } as any;

    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    };
  });

  it('renders nothing in view mode when no totpUri is set', () => {
    const { container } = render(
      <TotpCard totpUri={undefined} isEditing={false} onChange={vi.fn()} />
    );
    expect(container.firstChild).toBeNull();
  });

  it('renders live formatted code, copies it, and opens QR dialog in view mode', async () => {
    const onCopyFeedback = vi.fn();
    await act(async () => {
      render(
        <TotpCard
          totpUri={sampleUri}
          isEditing={false}
          onChange={vi.fn()}
          onCopyFeedback={onCopyFeedback}
        />
      );
    });

    expect(screen.getByTestId('totp-code-display')).toHaveTextContent('482 910');

    await act(async () => {
      fireEvent.click(screen.getByLabelText('Copy TOTP code'));
    });
    expect(window.clipboard.writeText).toHaveBeenCalledWith('482910', true);
    expect(onCopyFeedback).toHaveBeenCalledWith('Copied TOTP code to clipboard!');

    await act(async () => {
      fireEvent.click(screen.getByLabelText('Show TOTP QR code'));
    });
    expect(window.totp.generateQr).toHaveBeenCalledWith(sampleUri);
    expect(await screen.findByAltText('TOTP QR Code')).toBeInTheDocument();
  });

  it('parses input and shows validation error for HOTP in edit mode', async () => {
    const onChange = vi.fn();
    await act(async () => {
      render(<TotpCard totpUri={undefined} isEditing={true} onChange={onChange} />);
    });

    const input = screen.getByLabelText(/otpauth:\/\/ URI/i);
    await act(async () => {
      fireEvent.change(input, { target: { value: 'JBSWY3DPEHPK3PXP' } });
    });
    expect(window.totp.parse).toHaveBeenCalled();
    expect(onChange).toHaveBeenCalledWith(sampleUri);

    vi.mocked(window.totp.parse).mockRejectedValueOnce(
      new Error('Counter-based HOTP is not supported; only TOTP is supported.')
    );
    await act(async () => {
      fireEvent.change(input, { target: { value: 'otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP' } });
    });
    expect(await screen.findByText(/HOTP is not supported/i)).toBeInTheDocument();
  });
});
