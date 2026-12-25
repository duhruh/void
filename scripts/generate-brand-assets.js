const fs = require('fs');
const path = require('path');

const REPO_ROOT = path.resolve(__dirname, '..');
const OUT_DIR = path.join(REPO_ROOT, 'src/assets/products');

const PRODUCTS = [
  {
    id: 'void-android',
    name: 'Void Android',
    sublabel: 'ANDROID',
    usesFlagshipMark: true,
    dark: {
      ring: ['#7C3AED', '#B599FF', '#38BDF8', '#3CD3C1'],
      caustic: ['#E0D4FF', '#F0F9FF', '#99F6E4'],
      accent: '#4ADE80',
      flash: '#DCFCE7',
      abyssEnd: '#38BDF8',
    },
    light: {
      ring: ['#5B21B6', '#7C3AED', '#0284C7', '#0D9488'],
      caustic: ['#DDD6FE', '#E0F2FE', '#CCFBF1'],
      accent: '#15803D',
      flash: '#BBF7D0',
      abyssEnd: '#070510',
    },
  },
  {
    id: 'void-core',
    name: 'Void Core',
    sublabel: 'CORE',
    usesFlagshipMark: false,
    dark: {
      ring: ['#EA580C', '#FB923C', '#FDE68A', '#B599FF'],
      caustic: ['#FFEDD5', '#FEF3C7', '#E0D4FF'],
      accent: '#FB923C',
      flash: '#FEF3C7',
      abyssEnd: '#FB923C',
    },
    light: {
      ring: ['#9A3412', '#EA580C', '#D97706', '#6D28D9'],
      caustic: ['#FED7AA', '#FDE68A', '#DDD6FE'],
      accent: '#C2410C',
      flash: '#FFEDD5',
      abyssEnd: '#070510',
    },
  },
  {
    id: 'void-pinentry',
    name: 'Void Pinentry',
    sublabel: 'PINENTRY',
    usesFlagshipMark: false,
    dark: {
      ring: ['#D97706', '#F59E0B', '#FDE047', '#B599FF'],
      caustic: ['#FEF3C7', '#FEF9C3', '#E0D4FF'],
      accent: '#F59E0B',
      flash: '#FEF9C3',
      abyssEnd: '#F59E0B',
    },
    light: {
      ring: ['#92400E', '#D97706', '#CA8A04', '#6D28D9'],
      caustic: ['#FDE68A', '#FEF08A', '#DDD6FE'],
      accent: '#B45309',
      flash: '#FEF3C7',
      abyssEnd: '#070510',
    },
  },
  {
    id: 'void-drop',
    name: 'Void Drop',
    sublabel: 'DROP',
    usesFlagshipMark: false,
    dark: {
      ring: ['#0D9488', '#3CD3C1', '#38BDF8', '#E0F2FE'],
      caustic: ['#CCFBF1', '#E0F2FE', '#FFFFFF'],
      accent: '#3CD3C1',
      flash: '#CCFBF1',
      abyssEnd: '#3CD3C1',
    },
    light: {
      ring: ['#115E59', '#0D9488', '#0284C7', '#0369A1'],
      caustic: ['#99F6E4', '#BAE6FD', '#E0F2FE'],
      accent: '#0F766E',
      flash: '#CCFBF1',
      abyssEnd: '#070510',
    },
  },
  {
    id: 'void-cli',
    name: 'Void CLI',
    sublabel: 'CLI',
    usesFlagshipMark: false,
    dark: {
      ring: ['#059669', '#4ADE80', '#38BDF8', '#B599FF'],
      caustic: ['#DCFCE7', '#E0F2FE', '#E0D4FF'],
      accent: '#4ADE80',
      flash: '#DCFCE7',
      abyssEnd: '#4ADE80',
    },
    light: {
      ring: ['#065F46', '#15803D', '#0284C7', '#5B21B6'],
      caustic: ['#BBF7D0', '#BAE6FD', '#DDD6FE'],
      accent: '#15803D',
      flash: '#DCFCE7',
      abyssEnd: '#070510',
    },
  },
  {
    id: 'void-origin-bridge',
    name: 'Void Origin Bridge',
    sublabel: 'ORIGIN BRIDGE',
    usesFlagshipMark: false,
    dark: {
      ring: ['#E11D48', '#FB7185', '#B599FF', '#38BDF8'],
      caustic: ['#FFE4E6', '#E0D4FF', '#E0F2FE'],
      accent: '#FB7185',
      flash: '#FFE4E6',
      abyssEnd: '#FB7185',
    },
    light: {
      ring: ['#9F1239', '#E11D48', '#7C3AED', '#0284C7'],
      caustic: ['#FECDD3', '#DDD6FE', '#BAE6FD'],
      accent: '#E11D48',
      flash: '#FFE4E6',
      abyssEnd: '#070510',
    },
  },
  {
    id: 'void-broker',
    name: 'Void Broker',
    sublabel: 'BROKER',
    usesFlagshipMark: false,
    dark: {
      ring: ['#DB2777', '#F472B6', '#B599FF', '#38BDF8'],
      caustic: ['#FCE7F3', '#E0D4FF', '#E0F2FE'],
      accent: '#F472B6',
      flash: '#FCE7F3',
      abyssEnd: '#F472B6',
    },
    light: {
      ring: ['#9D174D', '#DB2777', '#7C3AED', '#0284C7'],
      caustic: ['#FBCFE8', '#DDD6FE', '#BAE6FD'],
      accent: '#BE185D',
      flash: '#FCE7F3',
      abyssEnd: '#070510',
    },
  },
  {
    id: 'void-relay',
    name: 'Void Relay',
    sublabel: 'RELAY',
    usesFlagshipMark: false,
    dark: {
      ring: ['#0284C7', '#38BDF8', '#99F6E4', '#B599FF'],
      caustic: ['#E0F2FE', '#CCFBF1', '#E0D4FF'],
      accent: '#38BDF8',
      flash: '#E0F2FE',
      abyssEnd: '#38BDF8',
    },
    light: {
      ring: ['#075985', '#0284C7', '#0D9488', '#5B21B6'],
      caustic: ['#BAE6FD', '#99F6E4', '#DDD6FE'],
      accent: '#0284C7',
      flash: '#E0F2FE',
      abyssEnd: '#070510',
    },
  },
];

function renderOrbitalSvg(id, color, flash, bgRing, isMono) {
  const flashFill = isMono ? color : flash;
  switch (id) {
    case 'void-core':
      return [
        `  <g>`,
        `    <polygon points="64,10 110.8,37 110.8,91 64,118 17.2,91 17.2,37" fill="none" stroke="${color}" stroke-width="3.2" stroke-linejoin="round" opacity="0.9" />`,
        `    <circle cx="64" cy="10" r="4.1" fill="${flashFill}" />`,
        `    <circle cx="110.8" cy="37" r="4.1" fill="${color}" />`,
        `    <circle cx="110.8" cy="91" r="4.1" fill="${color}" />`,
        `    <circle cx="64" cy="118" r="4.1" fill="${color}" />`,
        `    <circle cx="17.2" cy="91" r="4.1" fill="${color}" />`,
        `    <circle cx="17.2" cy="37" r="4.1" fill="${color}" />`,
        `  </g>`,
      ].join('\n');
    case 'void-pinentry':
      return [
        `  <g>`,
        `    <path d="M22,42 A47,47 0 0,1 106,42" fill="none" stroke="${color}" stroke-width="2.6" stroke-dasharray="4 5" stroke-linecap="round" opacity="0.72" />`,
        `    <circle cx="28.6" cy="28.6" r="6.2" fill="${color}" stroke="${bgRing}" stroke-width="2.2" />`,
        `    <circle cx="64" cy="14" r="6.2" fill="${color}" stroke="${bgRing}" stroke-width="2.2" />`,
        `    <circle cx="99.4" cy="28.6" r="6.2" fill="${color}" stroke="${bgRing}" stroke-width="2.2" />`,
        `  </g>`,
      ].join('\n');
    case 'void-drop':
      return [
        `  <g>`,
        `    <path d="M64,15 A49,49 0 0,1 113,64" fill="none" stroke="${color}" stroke-width="4" stroke-linecap="round" />`,
        `    <path d="M70,7 A58,58 0 0,1 121,58" fill="none" stroke="${flashFill}" stroke-width="3.6" stroke-linecap="round" opacity="0.72" />`,
        `  </g>`,
      ].join('\n');
    case 'void-cli':
      return [
        `  <g>`,
        `    <path d="M22,44 L10,64 L22,84" fill="none" stroke="${color}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />`,
        `    <path d="M106,44 L118,64 L106,84" fill="none" stroke="${color}" stroke-width="5" stroke-linecap="round" stroke-linejoin="round" />`,
        `  </g>`,
      ].join('\n');
    case 'void-origin-bridge':
      return [
        `  <g transform="rotate(-24 64 64)">`,
        `    <ellipse cx="64" cy="64" rx="56" ry="20" fill="none" stroke="${color}" stroke-width="3.6" />`,
        `    <circle cx="111" cy="49.5" r="6" fill="${flashFill}" stroke="${bgRing}" stroke-width="2.2" />`,
        `  </g>`,
      ].join('\n');
    case 'void-broker':
      return [
        `  <g>`,
        `    <circle cx="64" cy="64" r="50" fill="none" stroke="${color}" stroke-width="2.8" stroke-dasharray="6 8" stroke-linecap="round" opacity="0.82" />`,
        `    <circle cx="14" cy="64" r="7" fill="${bgRing}" stroke="${color}" stroke-width="3.8" />`,
        `    <circle cx="114" cy="64" r="7" fill="${flashFill}" stroke="${bgRing}" stroke-width="2" />`,
        `  </g>`,
      ].join('\n');
    case 'void-relay':
      return [
        `  <g>`,
        `    <path d="M28,28 A50,50 0 0,0 28,100" fill="none" stroke="${color}" stroke-width="3.8" stroke-linecap="round" />`,
        `    <path d="M100,28 A50,50 0 0,1 100,100" fill="none" stroke="${color}" stroke-width="3.8" stroke-linecap="round" />`,
        `    <path d="M20,22 A60,60 0 0,0 20,106" fill="none" stroke="${flashFill}" stroke-width="3.2" stroke-linecap="round" opacity="0.68" />`,
        `    <path d="M108,22 A60,60 0 0,1 108,106" fill="none" stroke="${flashFill}" stroke-width="3.2" stroke-linecap="round" opacity="0.68" />`,
        `  </g>`,
      ].join('\n');
    default:
      return '';
  }
}

function buildMarkInner(product, mode, idPrefix) {
  const isFlagship = product.usesFlagshipMark;
  const ringR = isFlagship ? 44 : 34;
  const abyssR = isFlagship ? 42.5 : 32.8;
  const silverR = isFlagship ? 32 : 25;
  const ringSw = isFlagship ? 7 : 5.8;
  const bloomSw = isFlagship ? 10 : 8.5;

  if (mode === 'mono') {
    const orbital = isFlagship ? '' : '\n' + renderOrbitalSvg(product.id, 'currentColor', 'currentColor', '#18181B', true);
    return `  <circle cx="64" cy="64" r="${ringR}" fill="none" stroke="currentColor" stroke-width="${isFlagship ? 9 : 7}" />
  <circle cx="64" cy="64" r="${isFlagship ? 24 : 19}" fill="currentColor" opacity="0.22" />
  <circle cx="64" cy="64" r="${isFlagship ? 10 : 8}" fill="currentColor" />${orbital}`;
  }

  const isDark = mode === 'dark';
  const pal = isDark ? product.dark : product.light;
  const bgRing = isDark ? '#08070D' : '#FAF9FD';
  const orbital = isFlagship ? '' : '\n' + renderOrbitalSvg(product.id, pal.accent, pal.flash, bgRing, false);

  return `  <defs>
    <radialGradient id="${idPrefix}-abyss" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="#020105" />
      <stop offset="48%" stop-color="#020105" />
      <stop offset="${isDark ? '78%' : '76%'}" stop-color="#0D0920" />
      <stop offset="${isDark ? '94%' : '92%'}" stop-color="#221647" />
      <stop offset="100%" stop-color="${pal.abyssEnd}" stop-opacity="${isDark ? '0.38' : '1'}" />
    </radialGradient>
    <radialGradient id="${idPrefix}-silver" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="#F8FAFC" stop-opacity="0.96" />
      <stop offset="24%" stop-color="#CBD5E1" stop-opacity="0.72" />
      <stop offset="56%" stop-color="#64748B" stop-opacity="0.34" />
      <stop offset="100%" stop-color="${isDark ? '#020105' : '#070510'}" stop-opacity="0" />
    </radialGradient>
    <linearGradient id="${idPrefix}-ring" x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="${pal.ring[0]}" />
      <stop offset="34%" stop-color="${pal.ring[1]}" />
      <stop offset="68%" stop-color="${pal.ring[2]}" />
      <stop offset="100%" stop-color="${pal.ring[3]}" />
    </linearGradient>
    <linearGradient id="${idPrefix}-caustic" x1="20" y1="20" x2="108" y2="108" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="${pal.caustic[0]}" stop-opacity="${isDark ? '0.65' : '0.6'}" />
      <stop offset="50%" stop-color="${pal.caustic[1]}" stop-opacity="${isDark ? '0.4' : '0.45'}" />
      <stop offset="100%" stop-color="${pal.caustic[2]}" stop-opacity="${isDark ? '0.6' : '0.55'}" />
    </linearGradient>
    <filter id="${idPrefix}-glow" x="-35%" y="-35%" width="170%" height="170%">
      <feGaussianBlur stdDeviation="${isDark ? '3.4' : '3'}" result="blur" />
      <feMerge>
        <feMergeNode in="blur" />
        <feMergeNode in="SourceGraphic" />
      </feMerge>
    </filter>
  </defs>
  <circle cx="64" cy="64" r="${ringR}" fill="none" stroke="url(#${idPrefix}-ring)" stroke-width="${bloomSw}" stroke-opacity="${isDark ? '0.42' : '0.3'}" filter="url(#${idPrefix}-glow)" />
  <circle cx="64" cy="64" r="${abyssR}" fill="url(#${idPrefix}-abyss)" />
  <circle cx="64" cy="64" r="${silverR}" fill="url(#${idPrefix}-silver)" />
  <circle cx="64" cy="64" r="${ringR}" fill="none" stroke="url(#${idPrefix}-ring)" stroke-width="${ringSw}" />
  <circle cx="64" cy="64" r="${abyssR}" fill="none" stroke="url(#${idPrefix}-caustic)" stroke-width="1.5" stroke-opacity="${isDark ? '0.52' : '0.45'}" />${orbital}`;
}

function buildMarkSvg(product, mode) {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="100%" height="100%" role="img" aria-label="${product.name}">
${buildMarkInner(product, mode, `${product.id}-${mode}`)}
</svg>
`;
}

// Canonical Option 2 Slash Lockup: [Orbital-◉]  VOID  /  SUB
function buildLockupSvg(product, mode) {
  const isDark = mode === 'dark';
  const pal = isDark ? product.dark : product.light;
  const letterColor = isDark ? '#E2E8F0' : '#171426';
  const slashColor = isDark ? 'rgba(226, 232, 240, 0.36)' : 'rgba(23, 20, 38, 0.32)';
  const label = product.sublabel;
  // Generous width estimate for uppercase tracked monospace sublabel so text never clips
  const estLabelWidth = Math.ceil(label.length * 16.5 + 24);
  const labelX = 278;
  const totalWidth = labelX + estLabelWidth + 14;
  const idPrefix = `${product.id}-lk-${mode}`;
  const innerMark = buildMarkInner(product, mode, idPrefix)
    .split('\n')
    .map((l) => `  ${l}`)
    .join('\n');

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${totalWidth} 88" width="${totalWidth}" height="88" role="img" aria-label="${product.name}">
  <svg x="8" y="8" width="72" height="72" viewBox="0 0 128 128" overflow="visible">
${innerMark}
  </svg>
  <g transform="translate(98, 22) scale(0.88)" fill="none" stroke="${letterColor}" stroke-width="5.2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M 6 5 L 21 45 L 36 5" />
    <circle cx="71" cy="25" r="20" />
    <path d="M 107 5 L 107 45" />
    <path d="M 127 5 L 139 5 A 20 20 0 0 1 139 45 L 127 45 Z" />
  </g>
  <line x1="258" y1="24" x2="246" y2="64" stroke="${slashColor}" stroke-width="2.4" stroke-linecap="round" />
  <text x="${labelX}" y="51" font-family="'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Menlo, monospace" font-size="22" font-weight="600" letter-spacing="2.8" fill="${pal.accent}">${label}</text>
</svg>
`;
}

fs.mkdirSync(OUT_DIR, { recursive: true });

let count = 0;
for (const product of PRODUCTS) {
  if (!product.usesFlagshipMark) {
    for (const mode of ['dark', 'light', 'mono']) {
      const filePath = path.join(OUT_DIR, `${product.id}-${mode}.svg`);
      fs.writeFileSync(filePath, buildMarkSvg(product, mode), 'utf8');
      count++;
    }
  }
  for (const mode of ['dark', 'light']) {
    const lockupPath = path.join(OUT_DIR, `${product.id}-lockup-${mode}.svg`);
    fs.writeFileSync(lockupPath, buildLockupSvg(product, mode), 'utf8');
    count++;
  }
}

console.log(`Generated ${count} canonical brand SVGs in ${path.relative(REPO_ROOT, OUT_DIR)}`);
