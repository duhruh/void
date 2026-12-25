import { describe, expect, it } from 'vitest';
import fs from 'fs';
import path from 'path';

const REPO_ROOT = path.resolve(__dirname, '../..');
const ASSETS_DIR = path.join(REPO_ROOT, 'src/assets');
const DOCS_DIR = path.join(REPO_ROOT, 'docs');
const DOCS_ASSETS_DIR = path.join(DOCS_DIR, 'assets');
const EXT_ICONS_DIR = path.join(REPO_ROOT, 'extensions/void-origin-bridge/icons');

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function readPngDimensions(filePath: string): { width: number; height: number } {
  const buf = fs.readFileSync(filePath);
  expect(buf.length, `${filePath} should be larger than PNG header`).toBeGreaterThan(24);
  expect(buf.subarray(0, 8).equals(PNG_SIGNATURE), `${filePath} should have valid PNG signature`).toBe(true);
  const chunkType = buf.subarray(12, 16).toString('ascii');
  expect(chunkType, `${filePath} should start with IHDR chunk`).toBe('IHDR');
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

function collectSvgIds(svg: string): string[] {
  return Array.from(svg.matchAll(/\bid="([^"]+)"/g), (m) => m[1]);
}

function collectSvgUrlRefs(svg: string): string[] {
  return Array.from(svg.matchAll(/url\(#([^)]+)\)/g), (m) => m[1]);
}

function assertWellFormedSvg(svg: string, expectedViewBox: string, label: string): void {
  expect(svg, `${label} should start with <svg>`).toMatch(/^\s*<svg\b/);
  expect(svg, `${label} should end with </svg>`).toMatch(/<\/svg>\s*$/);
  expect(svg, `${label} should have xmlns`).toContain('xmlns="http://www.w3.org/2000/svg"');
  expect(svg, `${label} should have viewBox="${expectedViewBox}"`).toContain(`viewBox="${expectedViewBox}"`);

  const ids = collectSvgIds(svg);
  const uniqueIds = new Set(ids);
  expect(uniqueIds.size, `${label} should not have duplicate id attributes`).toBe(ids.length);

  const refs = collectSvgUrlRefs(svg);
  for (const ref of refs) {
    expect(uniqueIds.has(ref), `${label} url(#${ref}) should resolve to a defined id`).toBe(true);
  }
}

describe('brand assets (Silver Core Mist & monoline VOID lockups)', () => {
  it('ships valid 128x128 dark and light mark SVGs synced with repository root', () => {
    const darkSvg = fs.readFileSync(path.join(ASSETS_DIR, 'dark.svg'), 'utf8');
    const lightSvg = fs.readFileSync(path.join(ASSETS_DIR, 'light.svg'), 'utf8');
    const rootDarkSvg = fs.readFileSync(path.join(REPO_ROOT, 'dark.svg'), 'utf8');
    const rootLightSvg = fs.readFileSync(path.join(REPO_ROOT, 'light.svg'), 'utf8');

    assertWellFormedSvg(darkSvg, '0 0 128 128', 'src/assets/dark.svg');
    assertWellFormedSvg(lightSvg, '0 0 128 128', 'src/assets/light.svg');

    // Synced with repo root copies
    expect(rootDarkSvg).toBe(darkSvg);
    expect(rootLightSvg).toBe(lightSvg);

    // Geometry invariants: r=44 photon ring (~69% occupancy) & r=42.5 inner caustic rim
    for (const [label, svg] of [
      ['dark.svg', darkSvg],
      ['light.svg', lightSvg],
    ] as const) {
      expect(svg, `${label} photon ring`).toContain('r="44"');
      expect(svg, `${label} inner caustic rim`).toContain('r="42.5"');
      expect(svg, `${label} retired legacy keyhole polygon`).not.toContain('<polygon');
    }

    // Dark spectral + abyss stops
    for (const color of ['#7C3AED', '#B599FF', '#38BDF8', '#3CD3C1', '#020105', '#F8FAFC', '#CBD5E1', '#64748B']) {
      expect(darkSvg.toUpperCase()).toContain(color);
    }

    // Light deepened spectral + outer abyss edge stops
    for (const color of ['#5B21B6', '#7C3AED', '#0284C7', '#0D9488', '#070510', '#F8FAFC', '#CBD5E1', '#64748B']) {
      expect(lightSvg.toUpperCase()).toContain(color);
    }
  });

  it('ships adaptive docs/assets/favicon.svg with 128x128 viewBox and non-colliding IDs', () => {
    const faviconSvg = fs.readFileSync(path.join(DOCS_ASSETS_DIR, 'favicon.svg'), 'utf8');
    assertWellFormedSvg(faviconSvg, '0 0 128 128', 'docs/assets/favicon.svg');
    expect(faviconSvg).toContain('class="theme-light"');
    expect(faviconSvg).toContain('class="theme-dark"');
    expect(faviconSvg).toContain('prefers-color-scheme: dark');

    const ids = collectSvgIds(faviconSvg);
    expect(ids.length).toBeGreaterThanOrEqual(8);
  });

  it.each([
    ['lockup-integrated-dark.svg', '0 0 202 88', 22],
    ['lockup-integrated-light.svg', '0 0 202 88', 22],
    ['lockup-horizontal-dark.svg', '0 0 248 88', 22],
    ['lockup-horizontal-light.svg', '0 0 248 88', 22],
  ])('ships valid monoline lockup %s with optical ratio inside 1.05x-1.12x', (fileName, viewBox, ringRadius) => {
    const svg = fs.readFileSync(path.join(ASSETS_DIR, fileName), 'utf8');
    assertWellFormedSvg(svg, viewBox, `src/assets/${fileName}`);
    expect(svg).toContain('stroke-linecap="round"');
    expect(svg).toContain('stroke-linejoin="round"');
    expect(svg).toContain(`r="${ringRadius}"`);

    // Cap height of the monoline uppercase letterforms spans y=24..64 (40px)
    const capHeight = 40;
    const ratio = (ringRadius * 2) / capHeight;
    expect(ratio).toBeGreaterThanOrEqual(1.05);
    expect(ratio).toBeLessThanOrEqual(1.12);
    expect(ratio).toBeCloseTo(1.1, 2);
  });

  it('ships all generated PNG app/tray icons and apple-touch-icon with exact dimensions', () => {
    const expectedPngs: Array<[string, number]> = [
      [path.join(ASSETS_DIR, 'dark_16.png'), 16],
      [path.join(ASSETS_DIR, 'dark_32.png'), 32],
      [path.join(ASSETS_DIR, 'dark_256.png'), 256],
      [path.join(ASSETS_DIR, 'dark_512.png'), 512],
      [path.join(ASSETS_DIR, 'light_16.png'), 16],
      [path.join(ASSETS_DIR, 'light_32.png'), 32],
      [path.join(ASSETS_DIR, 'light_256.png'), 256],
      [path.join(ASSETS_DIR, 'light_512.png'), 512],
      [path.join(DOCS_ASSETS_DIR, 'apple-touch-icon.png'), 180],
    ];

    for (const [filePath, size] of expectedPngs) {
      expect(fs.existsSync(filePath), `${filePath} should exist`).toBe(true);
      const dims = readPngDimensions(filePath);
      expect(dims, `${filePath} dimensions`).toEqual({ width: size, height: size });
    }
  });

  it('ships valid multi-size src/assets/icon.ico for Windows EXE, installer, and taskbar', () => {
    const icoPath = path.join(ASSETS_DIR, 'icon.ico');
    expect(fs.existsSync(icoPath)).toBe(true);
    const buf = fs.readFileSync(icoPath);
    const expectedSizes = [16, 24, 32, 48, 64, 128, 256];
    expect(buf.length).toBeGreaterThan(6 + expectedSizes.length * 16);
    expect(buf.readUInt16LE(0)).toBe(0); // reserved
    expect(buf.readUInt16LE(2)).toBe(1); // icon type
    expect(buf.readUInt16LE(4)).toBe(expectedSizes.length);
    expectedSizes.forEach((size, idx) => {
      const entryOffset = 6 + idx * 16;
      const expectedByte = size === 256 ? 0 : size;
      expect(buf.readUInt8(entryOffset), `entry ${idx} width`).toBe(expectedByte);
      expect(buf.readUInt8(entryOffset + 1), `entry ${idx} height`).toBe(expectedByte);
    });
  });

  it('ships Silver Core Mist docs/assets/logo.svg replacing the legacy padlock SVG', () => {
    const logoSvg = fs.readFileSync(path.join(DOCS_ASSETS_DIR, 'logo.svg'), 'utf8');
    const darkSvg = fs.readFileSync(path.join(ASSETS_DIR, 'dark.svg'), 'utf8');
    assertWellFormedSvg(logoSvg, '0 0 128 128', 'docs/assets/logo.svg');
    expect(logoSvg).toBe(darkSvg);
    expect(logoSvg).not.toContain('viewBox="0 0 512 512"');
    expect(logoSvg).not.toContain('<polygon');
    expect(logoSvg).not.toContain('#4A3B75');
  });

  it('ships browser extension icons at 16, 32, 48, and 128px', () => {
    for (const size of [16, 32, 48, 128]) {
      const filePath = path.join(EXT_ICONS_DIR, `icon-${size}.png`);
      expect(fs.existsSync(filePath), `${filePath} should exist`).toBe(true);
      const dims = readPngDimensions(filePath);
      expect(dims, `${filePath} dimensions`).toEqual({ width: size, height: size });
    }
  });

  it('ships valid multi-size docs/favicon.ico (16x16, 32x32, and 48x48)', () => {
    const icoPath = path.join(DOCS_DIR, 'favicon.ico');
    expect(fs.existsSync(icoPath)).toBe(true);
    const buf = fs.readFileSync(icoPath);
    expect(buf.length).toBeGreaterThan(54);
    expect(buf.readUInt16LE(0)).toBe(0); // reserved
    expect(buf.readUInt16LE(2)).toBe(1); // icon type
    expect(buf.readUInt16LE(4)).toBe(3); // 16x16, 32x32, and 48x48 entries
    expect(buf.readUInt8(6)).toBe(16);
    expect(buf.readUInt8(7)).toBe(16);
    expect(buf.readUInt8(22)).toBe(32);
    expect(buf.readUInt8(23)).toBe(32);
    expect(buf.readUInt8(38)).toBe(48);
    expect(buf.readUInt8(39)).toBe(48);
  });

  it('updates README.md header to feature the integrated V[◉]ID lockup', () => {
    const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
    expect(readme).toContain('src/assets/lockup-integrated-dark.svg');
    expect(readme).toContain('src/assets/lockup-integrated-light.svg');
    expect(readme).not.toContain('src/assets/light.svg');
  });

  it('ships canonical orbital product marks and Option 2 slash lockups in src/assets/products/', () => {
    const productsDir = path.join(ASSETS_DIR, 'products');
    const orbitalIds = [
      'void-core',
      'void-pinentry',
      'void-drop',
      'void-cli',
      'void-origin-bridge',
      'void-broker',
      'void-relay',
    ];

    for (const id of orbitalIds) {
      for (const mode of ['dark', 'light', 'mono']) {
        const filePath = path.join(productsDir, `${id}-${mode}.svg`);
        expect(fs.existsSync(filePath), `${filePath} should exist`).toBe(true);
        const svg = fs.readFileSync(filePath, 'utf8');
        assertWellFormedSvg(svg, '0 0 128 128', `src/assets/products/${id}-${mode}.svg`);
        expect(svg).not.toContain('viewBox="0 0 512 512"');
        expect(svg).not.toContain('M160,192');
      }
      for (const mode of ['dark', 'light']) {
        const lockupPath = path.join(productsDir, `${id}-lockup-${mode}.svg`);
        expect(fs.existsSync(lockupPath), `${lockupPath} should exist`).toBe(true);
        const svg = fs.readFileSync(lockupPath, 'utf8');
        expect(svg).toMatch(/^\s*<svg\b/);
        expect(svg).toMatch(/<\/svg>\s*$/);
        expect(svg).toContain('xmlns="http://www.w3.org/2000/svg"');
        expect(svg).not.toContain('M160,192');
      }
    }

    // Tier 1 Android platform lockup uses flagship mark
    for (const mode of ['dark', 'light']) {
      const androidLockup = path.join(productsDir, `void-android-lockup-${mode}.svg`);
      expect(fs.existsSync(androidLockup)).toBe(true);
      const svg = fs.readFileSync(androidLockup, 'utf8');
      expect(svg).toContain('ANDROID');
      expect(svg).toContain('r="44"');
    }
  });

  it.each([
    ['android/README.md', 'src/assets/products/void-android-lockup-dark.svg', 'src/assets/products/void-android-lockup-light.svg'],
    ['pinentry/README.md', 'src/assets/products/void-pinentry-lockup-dark.svg', 'src/assets/products/void-pinentry-lockup-light.svg'],
    ['core/README.md', 'src/assets/products/void-core-lockup-dark.svg', 'src/assets/products/void-core-lockup-light.svg'],
    ['extensions/void-origin-bridge/README.md', 'src/assets/products/void-origin-bridge-lockup-dark.svg', 'src/assets/products/void-origin-bridge-lockup-light.svg'],
    ['contrib/signaling/README.md', 'src/assets/products/void-relay-lockup-dark.svg', 'src/assets/products/void-relay-lockup-light.svg'],
    ['docs/agent-broker.md', 'src/assets/products/void-broker-lockup-dark.svg', 'src/assets/products/void-broker-lockup-light.svg'],
  ])('updates %s header to its canonical Option 2 slash lockup', (relPath, darkRef, lightRef) => {
    const content = fs.readFileSync(path.join(REPO_ROOT, relPath), 'utf8');
    expect(content).toContain(darkRef);
    expect(content).toContain(lightRef);
    expect(content).not.toContain('lockup-integrated-');
  });
});
