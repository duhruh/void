import React from 'react';
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { readFileSync } from 'fs';
import { resolve } from 'path';
import VoidSingularity from './VoidSingularity';
import { getVoidPalette } from './palettes';
import type { VoidSingularityVariant } from './types';

const ALL_VARIANTS: VoidSingularityVariant[] = [
  'aurora-tide',
  'gravitational-pull',
  'singularity-pulse',
  'dual-phase-plasma',
  'standing-wave',
  'horizon-progress',
];

describe('VoidSingularity', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each(ALL_VARIANTS)('renders %s variant with canonical 128x128 viewBox and zero green stops', (variant) => {
    const { container } = render(<VoidSingularity variant={variant} size={64} />);
    const svg = screen.getByTestId('void-singularity');

    expect(svg).toHaveAttribute('viewBox', '0 0 128 128');
    expect(svg).toHaveAttribute('width', '64');
    expect(svg).toHaveAttribute('height', '64');
    expect(svg).toHaveAttribute('data-variant', variant);
    expect(svg).toHaveAttribute('aria-hidden', 'true');
    expect(svg).not.toHaveAttribute('role');

    // Enforce RFC 0002 rule: zero emerald/green on the black-hole mark
    const markup = container.innerHTML.toLowerCase();
    expect(markup).not.toContain('#34d399');
    expect(markup).not.toContain('#059669');
    expect(markup).not.toContain('#4ade80');
    expect(markup).not.toContain('#22c55e');
    expect(markup).not.toContain('#15803d');
  });

  it('supports crisp compact rendering at 16px without blur filters', () => {
    const { container } = render(<VoidSingularity variant="aurora-tide" size={16} />);
    const svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('width', '16');
    expect(svg).toHaveAttribute('height', '16');
    expect(container.querySelector('filter')).not.toBeInTheDocument();
  });

  it('applies speed presets via data-speed and --void-dur-mult CSS variable', () => {
    const { rerender } = render(<VoidSingularity variant="gravitational-pull" speed="calm" />);
    let svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('data-speed', 'calm');
    expect(svg.style.getPropertyValue('--void-dur-mult')).toBe('1.54');

    rerender(<VoidSingularity variant="gravitational-pull" speed="crisp" />);
    svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('data-speed', 'crisp');
    expect(svg.style.getPropertyValue('--void-dur-mult')).toBe('1');

    rerender(<VoidSingularity variant="gravitational-pull" speed="hyper" />);
    svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('data-speed', 'hyper');
    expect(svg.style.getPropertyValue('--void-dur-mult')).toBe('0.64');
  });

  it('switches to amber-coral palette when tone="alert" and supports light mode contrast', () => {
    const darkAlert = getVoidPalette(true, 'alert');
    const lightSpectral = getVoidPalette(false, 'spectral');

    const { container, rerender } = render(
      <VoidSingularity variant="singularity-pulse" tone="alert" isDarkMode={true} size={64} />
    );
    expect(screen.getByTestId('void-singularity')).toHaveAttribute('data-tone', 'alert');
    expect(container.innerHTML).toContain(darkAlert.pulseExhale[0]);
    expect(container.innerHTML).toContain(darkAlert.pulseExhale[2]);

    rerender(
      <VoidSingularity variant="singularity-pulse" tone="spectral" isDarkMode={false} size={64} />
    );
    expect(container.innerHTML).toContain(lightSpectral.spectral[0]);
    expect(container.innerHTML).toContain(lightSpectral.pulseExhale[0]);
  });

  it('clamps horizon-progress values and triggers Gravitational Lock at progress=1', () => {
    const { rerender } = render(<VoidSingularity variant="horizon-progress" progress={-0.5} size={64} />);
    let svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('data-progress', '0');
    expect(svg).toHaveAttribute('data-locked', 'false');
    expect(svg).not.toHaveClass('void-hp-locked');

    rerender(<VoidSingularity variant="horizon-progress" progress={Number.NaN} size={64} />);
    svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('data-progress', '0');
    expect(svg).toHaveAttribute('data-locked', 'false');

    rerender(<VoidSingularity variant="horizon-progress" progress={0.5} size={64} />);
    svg = screen.getByTestId('void-singularity');
    const arc = screen.getByTestId('void-horizon-arc');
    expect(svg).toHaveAttribute('data-progress', '0.5');
    expect(svg).toHaveAttribute('data-locked', 'false');
    expect(Number(arc.getAttribute('stroke-dashoffset'))).toBeCloseTo(131.95, 1);

    rerender(<VoidSingularity variant="horizon-progress" progress={1.4} size={64} />);
    svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('data-progress', '1');
    expect(svg).toHaveAttribute('data-locked', 'true');
    expect(svg).toHaveClass('void-hp-locked');
    expect(Number(screen.getByTestId('void-horizon-arc').getAttribute('stroke-dashoffset'))).toBeCloseTo(0, 2);
    expect(screen.getByTestId('void-horizon-exhale')).toBeInTheDocument();

    // Resetting below 1 clears Gravitational Lock
    rerender(<VoidSingularity variant="horizon-progress" progress={0.25} size={64} />);
    svg = screen.getByTestId('void-singularity');
    expect(svg).toHaveAttribute('data-locked', 'false');
    expect(svg).not.toHaveClass('void-hp-locked');
  });

  it('sets role="img" and aria-label when label prop is provided', () => {
    render(<VoidSingularity variant="standing-wave" label="Waiting for peer" />);
    const img = screen.getByRole('img', { name: 'Waiting for peer' });
    expect(img).toBeInTheDocument();
    expect(img).not.toHaveAttribute('aria-hidden');
  });

  it('namespaces SVG defs IDs uniquely across multiple instances', () => {
    const { container } = render(
      <div>
        <VoidSingularity variant="aurora-tide" size={48} />
        <VoidSingularity variant="aurora-tide" size={48} />
        <VoidSingularity variant="horizon-progress" size={48} progress={0.6} />
      </div>
    );

    const ids = Array.from(container.querySelectorAll('defs [id]')).map((el) => el.getAttribute('id'));
    expect(ids.length).toBeGreaterThan(6);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('respects prefers-reduced-motion in both JS rAF scheduling and motion.css', () => {
    const rafSpy = vi.spyOn(window, 'requestAnimationFrame').mockReturnValue(1);
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: vi.fn().mockReturnValue({
        matches: true,
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
      }),
    });

    render(<VoidSingularity variant="aurora-tide" size={64} />);
    expect(rafSpy).not.toHaveBeenCalled();

    const css = readFileSync(resolve(__dirname, 'motion.css'), 'utf8');
    expect(css).toContain('@media (prefers-reduced-motion: reduce)');
    expect(css).toContain('animation: none !important');
    expect(css).toContain('scale(0.95)');
    expect(css).toContain('scale(1.04)');
    expect(css).toContain('scale(0.925)');
  });

  it('uses zero spinning animations for aurora-tide, gravitational-pull, singularity-pulse, and standing-wave', () => {
    const nonSpinning: VoidSingularityVariant[] = [
      'aurora-tide',
      'gravitational-pull',
      'singularity-pulse',
      'standing-wave',
    ];

    for (const variant of nonSpinning) {
      const { container, unmount } = render(<VoidSingularity variant={variant} size={64} />);
      expect(container.querySelector('.void-dp-cw')).not.toBeInTheDocument();
      expect(container.querySelector('.void-dp-ccw')).not.toBeInTheDocument();
      unmount();
    }

    const { container } = render(<VoidSingularity variant="dual-phase-plasma" size={64} />);
    expect(container.querySelector('.void-dp-cw')).toBeInTheDocument();
    expect(container.querySelector('.void-dp-ccw')).toBeInTheDocument();
  });
});
