import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import '@testing-library/jest-dom';
import VoidLockup from './VoidLockup';

describe('VoidLockup', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders integrated V[◉]ID lockup by default with 1.10 optical ratio and 202x88 viewBox', () => {
    const { container } = render(<VoidLockup animated height={56} label="Void" />);
    const lockup = screen.getByRole('img', { name: 'Void' });
    const svg = container.querySelector('svg');

    expect(lockup).toHaveAttribute('data-variant', 'integrated');
    expect(lockup).toHaveAttribute('data-animated', 'true');
    expect(lockup).toHaveAttribute('data-ratio', '1.1');
    expect(svg).toHaveAttribute('viewBox', '0 0 202 88');
    expect(svg).toHaveAttribute('height', '56');
    expect(container.querySelector('.void-ul-mist')).toBeInTheDocument();
  });

  it('supports custom optical ratio on integrated lockup', () => {
    const { container } = render(<VoidLockup ratio={1.05} height={60} />);
    const lockup = screen.getByTestId('void-lockup');
    expect(lockup).toHaveAttribute('data-ratio', '1.05');

    const circles = container.querySelectorAll('circle');
    const ringCircle = circles[circles.length - 1];
    // 22 * (1.05 / 1.10) = 21
    expect(Number(ringCircle.getAttribute('r'))).toBeCloseTo(21, 2);
  });

  it('renders horizontal [◉] VOID lockup with adaptive idle neutral state and active spectral ignition', () => {
    const { container, rerender } = render(
      <VoidLockup variant="horizontal" adaptive active={false} animated height={22} isDarkMode={true} label="Void" />
    );
    let lockup = screen.getByRole('img', { name: 'Void' });
    expect(lockup).toHaveAttribute('data-variant', 'horizontal');
    expect(lockup).toHaveAttribute('data-adaptive', 'true');
    expect(lockup).toHaveAttribute('data-active', 'false');
    expect(lockup).toHaveAttribute('data-animated', 'false');
    expect(lockup).toHaveClass('void-lockup-idle');
    expect(container.querySelector('linearGradient')).not.toBeInTheDocument();
    expect(container.innerHTML).toContain('#E2E8F0');

    // Light mode idle neutral ink
    rerender(
      <VoidLockup variant="horizontal" adaptive active={false} animated height={22} isDarkMode={false} label="Void" />
    );
    expect(container.innerHTML).toContain('#1E1B2E');

    // Active ignites spectral gradient & animation
    rerender(
      <VoidLockup variant="horizontal" adaptive active={true} animated height={22} isDarkMode={true} label="Void" />
    );
    lockup = screen.getByRole('img', { name: 'Void' });
    expect(lockup).toHaveAttribute('data-active', 'true');
    expect(lockup).toHaveAttribute('data-animated', 'true');
    expect(lockup).toHaveClass('void-lockup-spectral');
    expect(container.querySelector('linearGradient')).toBeInTheDocument();
    expect(container.querySelector('.void-hl-mist')).toBeInTheDocument();
  });

  it('forwards onClick handler for titlebar easter egg interactions', () => {
    const onClick = vi.fn();
    render(<VoidLockup variant="horizontal" adaptive height={22} label="Void" onClick={onClick} />);
    fireEvent.click(screen.getByRole('img', { name: 'Void' }));
    expect(onClick).toHaveBeenCalledTimes(1);
  });

  it('namespaces SVG defs IDs uniquely across multiple lockup instances', () => {
    const { container } = render(
      <div>
        <VoidLockup variant="integrated" animated height={48} />
        <VoidLockup variant="integrated" animated height={48} />
        <VoidLockup variant="horizontal" active animated height={24} />
      </div>
    );
    const ids = Array.from(container.querySelectorAll('defs [id]')).map((el) => el.getAttribute('id'));
    expect(ids.length).toBeGreaterThanOrEqual(6);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('renders canonical Option 2 slash lockup when product prop is provided', () => {
    const { container } = render(
      <div>
        <VoidLockup product="void-pinentry" height={40} animated label="Void Pinentry" />
        <VoidLockup product="void-android" height={40} label="Void Android" />
      </div>
    );

    const pinentry = screen.getByRole('img', { name: 'Void Pinentry' });
    expect(pinentry).toHaveAttribute('data-variant', 'product-slash');
    expect(pinentry).toHaveAttribute('data-product', 'void-pinentry');
    expect(pinentry.textContent).toContain('/');
    expect(pinentry.textContent).toContain('PINENTRY');
    expect(pinentry.querySelector('svg[viewBox="72 19 166 50"]')).toBeInTheDocument();

    const android = screen.getByRole('img', { name: 'Void Android' });
    expect(android).toHaveAttribute('data-variant', 'product-slash');
    expect(android).toHaveAttribute('data-product', 'void-android');
    expect(android.textContent).toContain('ANDROID');
    expect(android.querySelector('[data-product="void-android"]')).toBeInTheDocument();

    const ids = Array.from(container.querySelectorAll('defs [id]')).map((el) =>
      el.getAttribute('id')
    );
    expect(new Set(ids).size).toBe(ids.length);
  });
});
