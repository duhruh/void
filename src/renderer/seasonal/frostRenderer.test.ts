import { describe, it, expect } from 'vitest';
import { SnowHeightfield, renderFrostFrame } from './frostRenderer';

describe('frostRenderer', () => {
  describe('SnowHeightfield', () => {
    it('builds organic uneven corner-biased drifts when idle and melts when active', () => {
      const field = new SnowHeightfield(600, false);

      // Initially empty
      expect(field.getHeightAt(10)).toBe(0);
      expect(field.getHeightAt(300)).toBe(0);

      // Drift ceiling is higher near corners than dead-center and varies organically
      const leftCornerCeiling = field.getCeilingAt(4);
      const centerCeiling = field.getCeilingAt(300);
      const rightCornerCeiling = field.getCeilingAt(596);
      expect(leftCornerCeiling).toBeGreaterThan(centerCeiling);
      expect(rightCornerCeiling).toBeGreaterThan(centerCeiling);

      const sampled = [60, 140, 220, 300, 380, 460, 540].map((x) => field.getCeilingAt(x));
      const uniqueValues = new Set(sampled.map((v) => v.toFixed(2)));
      expect(uniqueValues.size).toBeGreaterThan(2);

      // Force idle accumulation
      for (let i = 0; i < 20; i++) {
        field.update(0.05, 1.0, true);
      }
      expect(field.getHeightAt(4)).toBeGreaterThan(5);
      expect(field.getHeightAt(300)).toBeGreaterThan(1);

      // Thaw back to active (0)
      for (let i = 0; i < 40; i++) {
        field.update(0.05, 0.0, true);
      }
      expect(field.getHeightAt(4)).toBeLessThan(0.5);
      expect(field.getHeightAt(300)).toBeLessThan(0.5);
    });

    it('deposits snow locally and brushes it away when cursor sweeps the bottom edge', () => {
      const field = new SnowHeightfield(400, false);
      field.deposit(200, 2.0);
      const deposited = field.getHeightAt(200);
      expect(deposited).toBeGreaterThan(0);
      expect(field.getHeightAt(40)).toBe(0);

      // Cursor high above bottom edge should not brush snow
      expect(field.brush(200, 100, 400)).toBe(0);

      // Cursor right on bottom edge brushes snow away and returns displaced amount
      const displaced = field.brush(200, 396, 400, 28);
      expect(displaced).toBeGreaterThan(0);
      expect(field.getHeightAt(200)).toBeLessThan(deposited);
    });
  });

  describe('renderFrostFrame', () => {
    it('fails gracefully (returning null) when canvas 2D is unavailable in jsdom', () => {
      const result = renderFrostFrame(600, 400, 1, true, false, 'full');
      expect(result).toBeNull();
    });
  });
});
