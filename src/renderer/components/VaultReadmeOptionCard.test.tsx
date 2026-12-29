import React from 'react';
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import VaultReadmeOptionCard from './VaultReadmeOptionCard';

describe('VaultReadmeOptionCard', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.windowControl = {
      openExternal: vi.fn().mockResolvedValue(true),
    } as any;
    window.clipboard = {
      writeText: vi.fn().mockResolvedValue(undefined),
    } as any;
  });

  it('shows Write label when absent and Overwrite + Custom warning when existing', () => {
    const { rerender } = render(
      <VaultReadmeOptionCard
        mode="checkbox"
        checked={true}
        onCheckedChange={vi.fn()}
        readmeExists={false}
        isNested={false}
      />
    );
    expect(screen.getByText('Write a Void README.md at repository root')).toBeInTheDocument();
    expect(screen.getByTestId('vault-readme-checkbox')).toBeChecked();

    rerender(
      <VaultReadmeOptionCard
        mode="checkbox"
        checked={false}
        onCheckedChange={vi.fn()}
        readmeExists={true}
        readmeIsVoidManaged={false}
        isNested={true}
        relativeSubdir="infra/vault"
      />
    );
    expect(screen.getByText('Overwrite existing README.md at directory root')).toBeInTheDocument();
    expect(screen.getByText('Custom README exists')).toBeInTheDocument();
    expect(screen.getByTestId('vault-readme-nested-chip')).toHaveTextContent(
      'Nested directory (infra/vault)'
    );
  });

  it('opens preview dialog, sanitizes rendered markdown, opens links safely, and switches to raw view', async () => {
    const markdown =
      '# Hello Vault\n\n<script>window.__xss = true;</script>\n\n[Void Docs](https://duhruh.me/void/docs.html)';

    render(
      <VaultReadmeOptionCard
        mode="checkbox"
        checked={true}
        onCheckedChange={vi.fn()}
        previewMarkdown={markdown}
      />
    );

    fireEvent.click(screen.getByTestId('vault-readme-preview-btn'));
    const rendered = await screen.findByTestId('vault-readme-preview-rendered');
    expect(rendered.innerHTML).not.toContain('<script');
    expect((window as any).__xss).toBeUndefined();

    const link = rendered.querySelector('a');
    expect(link).toBeTruthy();
    fireEvent.click(link!);
    expect(window.windowControl.openExternal).toHaveBeenCalledWith('https://duhruh.me/void/docs.html');

    fireEvent.click(screen.getByRole('tab', { name: 'Raw Markdown' }));
    expect(await screen.findByTestId('vault-readme-preview-raw')).toHaveTextContent('# Hello Vault');
  });

  it('supports action mode Write / Overwrite & Sync callbacks', async () => {
    const onWrite = vi.fn().mockResolvedValue(undefined);
    render(
      <VaultReadmeOptionCard
        mode="action"
        readmeExists={false}
        hasRemote={true}
        onWrite={onWrite}
      />
    );

    expect(screen.getByTestId('vault-readme-status-chip')).toHaveTextContent('No README.md yet');
    fireEvent.click(screen.getByTestId('vault-readme-write-btn'));
    await waitFor(() => {
      expect(onWrite).toHaveBeenCalledWith({ overwrite: false, syncAfter: false });
    });

    fireEvent.click(screen.getByTestId('vault-readme-write-sync-btn'));
    await waitFor(() => {
      expect(onWrite).toHaveBeenCalledWith({ overwrite: false, syncAfter: true });
    });
  });
});
