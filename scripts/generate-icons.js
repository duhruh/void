const { chromium } = require('@playwright/test');
const path = require('path');
const fs = require('fs');

function extractSvgInner(svgContent) {
  const match = svgContent.match(/<svg\b[^>]*>([\s\S]*?)<\/svg>/i);
  if (!match) {
    throw new Error('Malformed SVG: could not find <svg>...</svg> wrapper');
  }
  return match[1].trim();
}

function namespaceSvgIds(svgFragment, prefix) {
  const ids = new Set();
  const idRegex = /\bid="([^"]+)"/g;
  let match;
  while ((match = idRegex.exec(svgFragment)) !== null) {
    ids.add(match[1]);
  }
  let result = svgFragment;
  for (const id of ids) {
    const escaped = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const namespaced = `${prefix}${id}`;
    result = result
      .replace(new RegExp(`\\bid="${escaped}"`, 'g'), `id="${namespaced}"`)
      .replace(new RegExp(`url\\(#${escaped}\\)`, 'g'), `url(#${namespaced})`)
      .replace(new RegExp(`\\b(xlink:)?href="#${escaped}"`, 'g'), `$1href="#${namespaced}"`);
  }
  return result;
}

function createIco(entries) {
  const headerSize = 6;
  const dirEntrySize = 16;
  const header = Buffer.alloc(headerSize);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // type: 1 = icon
  header.writeUInt16LE(entries.length, 4);

  const dirEntries = [];
  const payloads = [];
  let offset = headerSize + dirEntrySize * entries.length;

  for (const { size, png } of entries) {
    const entry = Buffer.alloc(dirEntrySize);
    entry.writeUInt8(size === 256 ? 0 : size, 0); // width
    entry.writeUInt8(size === 256 ? 0 : size, 1); // height
    entry.writeUInt8(0, 2); // colorCount
    entry.writeUInt8(0, 3); // reserved
    entry.writeUInt16LE(1, 4); // planes
    entry.writeUInt16LE(32, 6); // bitCount
    entry.writeUInt32LE(png.length, 8); // bytesInRes
    entry.writeUInt32LE(offset, 12); // imageOffset
    dirEntries.push(entry);
    payloads.push(png);
    offset += png.length;
  }

  return Buffer.concat([header, ...dirEntries, ...payloads]);
}

async function convert() {
  const browser = await chromium.launch();
  const page = await browser.newPage();

  const assetsDir = path.resolve(__dirname, '../src/assets');
  const docsDir = path.resolve(__dirname, '../docs');
  const docsAssetsDir = path.join(docsDir, 'assets');
  const extIconsDir = path.resolve(__dirname, '../extensions/void-origin-bridge/icons');
  for (const dir of [assetsDir, docsAssetsDir, extIconsDir]) {
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
  }

  const svgs = {};

  for (const name of ['light', 'dark']) {
    const svgPath = path.join(assetsDir, `${name}.svg`);
    if (!fs.existsSync(svgPath)) {
      console.error(`SVG not found: ${svgPath}`);
      continue;
    }
    const svgContent = fs.readFileSync(svgPath, 'utf8');
    svgs[name] = svgContent;

    // Load SVG in browser
    await page.setContent(`
      <!DOCTYPE html>
      <html>
      <head>
        <style>
          body { margin: 0; padding: 0; overflow: hidden; background: transparent; }
          svg { width: 100vw; height: 100vh; display: block; }
        </style>
      </head>
      <body>
        ${svgContent}
      </body>
      </html>
    `);

    // Generate 16x16 PNG for System Tray
    await page.setViewportSize({ width: 16, height: 16 });
    const png16Path = path.join(assetsDir, `${name}_16.png`);
    await page.screenshot({
      path: png16Path,
      omitBackground: true,
      type: 'png'
    });
    console.log(`Generated ${png16Path}`);

    // Generate 32x32 PNG for HiDPI System Tray / Favicon
    await page.setViewportSize({ width: 32, height: 32 });
    const png32Path = path.join(assetsDir, `${name}_32.png`);
    await page.screenshot({
      path: png32Path,
      omitBackground: true,
      type: 'png'
    });
    console.log(`Generated ${png32Path}`);

    // Generate 256x256 PNG for BrowserWindow Taskbar/Window Icon
    await page.setViewportSize({ width: 256, height: 256 });
    const png256Path = path.join(assetsDir, `${name}_256.png`);
    await page.screenshot({
      path: png256Path,
      omitBackground: true,
      type: 'png'
    });
    console.log(`Generated ${png256Path}`);

    // Generate 512x512 PNG for electron-builder Packaging Icon
    await page.setViewportSize({ width: 512, height: 512 });
    const png512Path = path.join(assetsDir, `${name}_512.png`);
    await page.screenshot({
      path: png512Path,
      omitBackground: true,
      type: 'png'
    });
    console.log(`Generated ${png512Path}`);
  }

  // Generate marketing site favicons (docs/)
  if (svgs.light && svgs.dark) {
    const lightInner = namespaceSvgIds(extractSvgInner(svgs.light), 'fav-light-')
      .split(/\r?\n/)
      .map((line) => (line.trim() ? `    ${line.trim()}` : ''))
      .filter(Boolean)
      .join('\n');
    const darkInner = namespaceSvgIds(extractSvgInner(svgs.dark), 'fav-dark-')
      .split(/\r?\n/)
      .map((line) => (line.trim() ? `    ${line.trim()}` : ''))
      .filter(Boolean)
      .join('\n');

    const faviconSvg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">
  <style>
    .theme-dark { display: none; }
    @media (prefers-color-scheme: dark) {
      .theme-light { display: none; }
      .theme-dark { display: inline; }
    }
  </style>
  <g class="theme-light">
${lightInner}
  </g>
  <g class="theme-dark">
${darkInner}
  </g>
</svg>
`;
    const faviconSvgPath = path.join(docsAssetsDir, 'favicon.svg');
    fs.writeFileSync(faviconSvgPath, faviconSvg, 'utf8');
    console.log(`Generated ${faviconSvgPath}`);
  }

  if (svgs.dark) {
    // Sync docs/assets/logo.svg with Silver Core Mist dark mark (replaces legacy v1 padlock SVG)
    const docsLogoPath = path.join(docsAssetsDir, 'logo.svg');
    fs.writeFileSync(docsLogoPath, svgs.dark, 'utf8');
    console.log(`Generated ${docsLogoPath}`);

    // Load dark SVG once for all multi-resolution raster exports
    await page.setContent(`
      <!DOCTYPE html>
      <html>
      <head>
        <style>
          body { margin: 0; padding: 0; overflow: hidden; background: transparent; }
          svg { width: 100vw; height: 100vh; display: block; }
        </style>
      </head>
      <body>
        ${svgs.dark}
      </body>
      </html>
    `);

    const renderedPngs = new Map();
    for (const size of [16, 24, 32, 48, 64, 128, 256]) {
      await page.setViewportSize({ width: size, height: size });
      const png = await page.screenshot({
        omitBackground: true,
        type: 'png'
      });
      renderedPngs.set(size, png);
    }

    // Generate multi-resolution Windows app/installer/taskbar icon (src/assets/icon.ico)
    const appIcoEntries = [16, 24, 32, 48, 64, 128, 256].map((size) => ({
      size,
      png: renderedPngs.get(size)
    }));
    const appIcoPath = path.join(assetsDir, 'icon.ico');
    fs.writeFileSync(appIcoPath, createIco(appIcoEntries));
    console.log(`Generated ${appIcoPath}`);

    // Generate multi-size docs/favicon.ico (16x16, 32x32, and 48x48)
    const faviconIcoEntries = [16, 32, 48].map((size) => ({
      size,
      png: renderedPngs.get(size)
    }));
    const faviconIcoPath = path.join(docsDir, 'favicon.ico');
    fs.writeFileSync(faviconIcoPath, createIco(faviconIcoEntries));
    console.log(`Generated ${faviconIcoPath}`);

    // Generate browser extension icons (extensions/void-origin-bridge/icons/)
    // Uses canonical Void Origin Bridge orbital mark when generated.
    const extSvgPath = path.join(assetsDir, 'products', 'void-origin-bridge-dark.svg');
    const extSvgContent = fs.existsSync(extSvgPath)
      ? fs.readFileSync(extSvgPath, 'utf8')
      : svgs.dark;
    await page.setContent(`
      <!DOCTYPE html>
      <html>
      <head>
        <style>
          body { margin: 0; padding: 0; overflow: hidden; background: transparent; }
          svg { width: 100vw; height: 100vh; display: block; }
        </style>
      </head>
      <body>
        ${extSvgContent}
      </body>
      </html>
    `);
    for (const size of [16, 32, 48, 128]) {
      await page.setViewportSize({ width: size, height: size });
      const extPng = await page.screenshot({
        omitBackground: true,
        type: 'png'
      });
      const extIconPath = path.join(extIconsDir, `icon-${size}.png`);
      fs.writeFileSync(extIconPath, extPng);
      console.log(`Generated ${extIconPath}`);
    }

    // Generate 180x180 opaque Apple Touch Icon
    await page.setViewportSize({ width: 180, height: 180 });
    await page.setContent(`
      <!DOCTYPE html>
      <html>
      <head>
        <style>
          html, body { margin: 0; padding: 0; overflow: hidden; background: #0B0A10; }
          .wrap { box-sizing: border-box; width: 180px; height: 180px; padding: 24px; background: #0B0A10; }
          svg { width: 100%; height: 100%; display: block; }
        </style>
      </head>
      <body>
        <div class="wrap">${svgs.dark}</div>
      </body>
      </html>
    `);
    const appleTouchPath = path.join(docsAssetsDir, 'apple-touch-icon.png');
    await page.screenshot({
      path: appleTouchPath,
      omitBackground: false,
      type: 'png'
    });
    console.log(`Generated ${appleTouchPath}`);
  }

  await browser.close();
}

convert().catch((err) => {
  console.error(err);
  process.exit(1);
});
