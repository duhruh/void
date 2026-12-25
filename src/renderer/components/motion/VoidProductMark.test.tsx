import React from 'react';
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import VoidProductMark from './VoidProductMark';
import { VOID_PRODUCT_LIST } from './products';

describe('VoidProductMark', () => {
  it('renders all 9 canonical Void products with distinct animation IDs and unique SVG defs', () => {
    const { container } = render(
      <div>
        {VOID_PRODUCT_LIST.map((spec) => (
          <VoidProductMark
            key={spec.id}
            product={spec.id}
            size={48}
            animated
            label={spec.name}
          />
        ))}
      </div>
    );

    for (const spec of VOID_PRODUCT_LIST) {
      const el = screen.getByRole('img', { name: spec.name });
      expect(el).toHaveAttribute('data-product', spec.id);
      expect(el).toHaveAttribute('data-animation', spec.animationId);
      expect(el).toHaveAttribute('data-animated', 'true');
      expect(el).toHaveAttribute('data-compact', 'false');
      expect(el).toHaveAttribute('viewBox', '0 0 128 128');
    }

    const ids = Array.from(container.querySelectorAll('defs [id]')).map((el) =>
      el.getAttribute('id')
    );
    expect(ids.length).toBeGreaterThanOrEqual(VOID_PRODUCT_LIST.length * 4);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('enables compact stroke mode without blur filters at <= 24px', () => {
    const { container } = render(<VoidProductMark product="void-pinentry" size={16} />);
    const mark = screen.getByTestId('void-product-mark');
    expect(mark).toHaveAttribute('data-compact', 'true');
    expect(container.querySelector('filter')).not.toBeInTheDocument();
  });

  it('renders single-color monochrome geometry using currentColor when mono is true', () => {
    const { container } = render(<VoidProductMark product="void-drop" size={32} mono />);
    const mark = screen.getByTestId('void-product-mark');
    expect(mark).toHaveAttribute('data-mono', 'true');
    expect(container.querySelector('linearGradient')).not.toBeInTheDocument();
    expect(container.innerHTML).toContain('currentColor');
  });

  it('keeps pure untouched r=44 Silver Core Mist for Tier 1 flagship and Android', () => {
    const { container } = render(
      <div>
        <VoidProductMark product="void" size={64} />
        <VoidProductMark product="void-android" size={64} />
      </div>
    );
    const marks = container.querySelectorAll('[data-testid="void-product-mark"]');
    expect(marks).toHaveLength(2);
    marks.forEach((mark) => {
      expect(mark.innerHTML).toContain('r="44"');
      expect(mark.querySelector('polygon')).not.toBeInTheDocument();
    });
  });
});
