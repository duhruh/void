/**
 * Minimal, zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, EC levels L/M, Versions 1-14).
 * Outputs boolean module matrices or compact single-path SVG markup for offline Void Drop handoff.
 */

export type QrErrorCorrectionLevel = 'L' | 'M';

export interface QrMatrix {
  version: number;
  size: number;
  ecLevel: QrErrorCorrectionLevel;
  mask: number;
  modules: boolean[][];
}

export interface QrSvgOptions {
  size?: number;
  margin?: number;
  ecLevel?: QrErrorCorrectionLevel;
  fgColor?: string;
  bgColor?: string;
  title?: string;
}

interface EcBlockSpec {
  ecPerBlock: number;
  groups: Array<[blocks: number, dataPerBlock: number]>;
}

// ISO/IEC 18004 EC block tables for versions 1..14 (index 0 = version 1)
const EC_SPECS: Record<QrErrorCorrectionLevel, EcBlockSpec[]> = {
  L: [
    { ecPerBlock: 7, groups: [[1, 19]] },                 // V1  (26 cw)
    { ecPerBlock: 10, groups: [[1, 34]] },                // V2  (44 cw)
    { ecPerBlock: 15, groups: [[1, 55]] },                // V3  (70 cw)
    { ecPerBlock: 20, groups: [[1, 80]] },                // V4  (100 cw)
    { ecPerBlock: 26, groups: [[1, 108]] },               // V5  (134 cw)
    { ecPerBlock: 18, groups: [[2, 68]] },                // V6  (172 cw)
    { ecPerBlock: 20, groups: [[2, 78]] },                // V7  (196 cw)
    { ecPerBlock: 24, groups: [[2, 97]] },                // V8  (242 cw)
    { ecPerBlock: 30, groups: [[2, 116]] },               // V9  (292 cw)
    { ecPerBlock: 18, groups: [[2, 68], [2, 69]] },       // V10 (346 cw)
    { ecPerBlock: 20, groups: [[4, 81]] },                // V11 (404 cw)
    { ecPerBlock: 24, groups: [[2, 92], [2, 93]] },       // V12 (466 cw)
    { ecPerBlock: 26, groups: [[4, 107]] },               // V13 (532 cw)
    { ecPerBlock: 30, groups: [[3, 115], [1, 116]] },     // V14 (581 cw)
  ],
  M: [
    { ecPerBlock: 10, groups: [[1, 16]] },                // V1  (26 cw)
    { ecPerBlock: 16, groups: [[1, 28]] },                // V2  (44 cw)
    { ecPerBlock: 26, groups: [[1, 44]] },                // V3  (70 cw)
    { ecPerBlock: 18, groups: [[2, 32]] },                // V4  (100 cw)
    { ecPerBlock: 24, groups: [[2, 43]] },                // V5  (134 cw)
    { ecPerBlock: 16, groups: [[4, 27]] },                // V6  (172 cw)
    { ecPerBlock: 18, groups: [[4, 31]] },                // V7  (196 cw)
    { ecPerBlock: 22, groups: [[2, 38], [2, 39]] },       // V8  (242 cw)
    { ecPerBlock: 22, groups: [[3, 36], [2, 37]] },       // V9  (292 cw)
    { ecPerBlock: 26, groups: [[4, 43], [1, 44]] },       // V10 (346 cw)
    { ecPerBlock: 30, groups: [[1, 50], [4, 51]] },       // V11 (404 cw)
    { ecPerBlock: 22, groups: [[6, 36], [2, 37]] },       // V12 (466 cw)
    { ecPerBlock: 22, groups: [[8, 37], [1, 38]] },       // V13 (532 cw)
    { ecPerBlock: 24, groups: [[4, 40], [5, 41]] },       // V14 (581 cw)
  ],
};

// Alignment pattern center coordinates for versions 1..14
const ALIGNMENT_POSITIONS: number[][] = [
  [],                 // V1
  [6, 18],            // V2
  [6, 22],            // V3
  [6, 26],            // V4
  [6, 30],            // V5
  [6, 34],            // V6
  [6, 22, 38],        // V7
  [6, 24, 42],        // V8
  [6, 26, 46],        // V9
  [6, 28, 50],        // V10
  [6, 30, 54],        // V11
  [6, 32, 58],        // V12
  [6, 34, 62],        // V13
  [6, 26, 46, 66],    // V14
];

const EC_FORMAT_BITS: Record<QrErrorCorrectionLevel, number> = {
  L: 1, // 01
  M: 0, // 00
};

// Precompute GF(2^8) log/exp tables with primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= 0x11d;
    }
  }
  for (let i = 255; i < 512; i++) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function buildRsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function computeRsEcc(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = buildRsGenerator(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

function getDataCodewordCapacity(version: number, ecLevel: QrErrorCorrectionLevel): number {
  const spec = EC_SPECS[ecLevel][version - 1];
  return spec.groups.reduce((sum, [blocks, dataLen]) => sum + blocks * dataLen, 0);
}

function getCharCountBits(version: number): number {
  return version <= 9 ? 8 : 16;
}

function selectVersion(byteLength: number, ecLevel: QrErrorCorrectionLevel): number {
  for (let v = 1; v <= 14; v++) {
    const dataBytes = getDataCodewordCapacity(v, ecLevel);
    const headerBits = 4 + getCharCountBits(v);
    const totalBitsNeeded = headerBits + byteLength * 8;
    if (totalBitsNeeded <= dataBytes * 8) {
      return v;
    }
  }
  const maxL = getDataCodewordCapacity(14, 'L') - 3;
  throw new Error(
    `QR payload too long (${byteLength} bytes). Maximum supported for EC level ${ecLevel} is ${
      ecLevel === 'L' ? maxL : getDataCodewordCapacity(14, 'M') - 3
    } bytes.`
  );
}

function appendBits(bits: number[], value: number, count: number): void {
  for (let i = count - 1; i >= 0; i--) {
    bits.push((value >>> i) & 1);
  }
}

function encodeDataCodewords(bytes: Uint8Array, version: number, ecLevel: QrErrorCorrectionLevel): Uint8Array {
  const capacity = getDataCodewordCapacity(version, ecLevel);
  const maxBits = capacity * 8;
  const bits: number[] = [];

  // Byte mode indicator: 0100
  appendBits(bits, 0b0100, 4);
  appendBits(bits, bytes.length, getCharCountBits(version));
  for (const b of bytes) {
    appendBits(bits, b, 8);
  }

  // Terminator (up to 4 zero bits)
  const terminatorLen = Math.min(4, maxBits - bits.length);
  appendBits(bits, 0, terminatorLen);

  // Pad to byte boundary
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }

  const data = new Uint8Array(capacity);
  let idx = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) {
      byte = (byte << 1) | bits[i + j];
    }
    data[idx++] = byte;
  }

  // Alternating pad bytes 0xEC, 0x11
  let toggle = false;
  while (idx < capacity) {
    data[idx++] = toggle ? 0x11 : 0xec;
    toggle = !toggle;
  }

  return data;
}

function interleaveCodewords(data: Uint8Array, version: number, ecLevel: QrErrorCorrectionLevel): Uint8Array {
  const spec = EC_SPECS[ecLevel][version - 1];
  const dataBlocks: Uint8Array[] = [];
  const eccBlocks: Uint8Array[] = [];

  let offset = 0;
  for (const [blockCount, dataLen] of spec.groups) {
    for (let b = 0; b < blockCount; b++) {
      const slice = data.subarray(offset, offset + dataLen);
      offset += dataLen;
      dataBlocks.push(slice);
      eccBlocks.push(computeRsEcc(slice, spec.ecPerBlock));
    }
  }

  const totalLen = data.length + eccBlocks.reduce((s, b) => s + b.length, 0);
  const out = new Uint8Array(totalLen);
  let pos = 0;

  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxDataLen; i++) {
    for (const block of dataBlocks) {
      if (i < block.length) {
        out[pos++] = block[i];
      }
    }
  }

  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const block of eccBlocks) {
      out[pos++] = block[i];
    }
  }

  return out;
}

function createEmptyGrid(size: number): boolean[][] {
  return Array.from({ length: size }, () => Array<boolean>(size).fill(false));
}

function setFunctionModule(
  modules: boolean[][],
  isFunction: boolean[][],
  r: number,
  c: number,
  val: boolean
): void {
  modules[r][c] = val;
  isFunction[r][c] = true;
}

function drawFinderPattern(
  modules: boolean[][],
  isFunction: boolean[][],
  topR: number,
  leftC: number
): void {
  const size = modules.length;
  for (let dr = -1; dr <= 7; dr++) {
    for (let dc = -1; dc <= 7; dc++) {
      const r = topR + dr;
      const c = leftC + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      setFunctionModule(modules, isFunction, r, c, inOuter && (isBorder || isCenter));
    }
  }
}

function drawAlignmentPattern(
  modules: boolean[][],
  isFunction: boolean[][],
  centerR: number,
  centerC: number
): void {
  for (let dr = -2; dr <= 2; dr++) {
    for (let dc = -2; dc <= 2; dc++) {
      const dist = Math.max(Math.abs(dr), Math.abs(dc));
      setFunctionModule(modules, isFunction, centerR + dr, centerC + dc, dist !== 1);
    }
  }
}

function drawFormatInfo(
  modules: boolean[][],
  isFunction: boolean[][],
  ecLevel: QrErrorCorrectionLevel,
  mask: number
): void {
  const size = modules.length;
  const data = (EC_FORMAT_BITS[ecLevel] << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  const bits = ((data << 10) | rem) ^ 0x5412;

  // First copy (top-left finder edges)
  for (let i = 0; i <= 5; i++) {
    setFunctionModule(modules, isFunction, 8, i, ((bits >>> i) & 1) === 1);
  }
  setFunctionModule(modules, isFunction, 8, 7, ((bits >>> 6) & 1) === 1);
  setFunctionModule(modules, isFunction, 8, 8, ((bits >>> 7) & 1) === 1);
  setFunctionModule(modules, isFunction, 7, 8, ((bits >>> 8) & 1) === 1);
  for (let i = 9; i < 15; i++) {
    setFunctionModule(modules, isFunction, 14 - i, 8, ((bits >>> i) & 1) === 1);
  }

  // Second copy (bottom-left and top-right finder edges)
  for (let i = 0; i < 8; i++) {
    setFunctionModule(modules, isFunction, size - 1 - i, 8, ((bits >>> i) & 1) === 1);
  }
  for (let i = 8; i < 15; i++) {
    setFunctionModule(modules, isFunction, 8, size - 15 + i, ((bits >>> i) & 1) === 1);
  }

  // Always-dark module
  setFunctionModule(modules, isFunction, 4 * ((size - 17) / 4) + 9, 8, true);
}

function drawVersionInfo(
  modules: boolean[][],
  isFunction: boolean[][],
  version: number
): void {
  if (version < 7) return;
  const size = modules.length;
  let rem = version;
  for (let i = 0; i < 12; i++) {
    rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  }
  const bits = (version << 12) | rem;
  for (let i = 0; i < 18; i++) {
    const bit = ((bits >>> i) & 1) === 1;
    const a = size - 11 + (i % 3);
    const b = Math.floor(i / 3);
    setFunctionModule(modules, isFunction, b, a, bit);
    setFunctionModule(modules, isFunction, a, b, bit);
  }
}

function buildFunctionTemplate(version: number, ecLevel: QrErrorCorrectionLevel): {
  modules: boolean[][];
  isFunction: boolean[][];
} {
  const size = version * 4 + 17;
  const modules = createEmptyGrid(size);
  const isFunction = createEmptyGrid(size);

  // Timing patterns
  for (let i = 0; i < size; i++) {
    setFunctionModule(modules, isFunction, 6, i, i % 2 === 0);
    setFunctionModule(modules, isFunction, i, 6, i % 2 === 0);
  }

  // Finder patterns + separators
  drawFinderPattern(modules, isFunction, 0, 0);
  drawFinderPattern(modules, isFunction, 0, size - 7);
  drawFinderPattern(modules, isFunction, size - 7, 0);

  // Alignment patterns
  const centers = ALIGNMENT_POSITIONS[version - 1];
  for (let i = 0; i < centers.length; i++) {
    for (let j = 0; j < centers.length; j++) {
      // Skip corners overlapping the three finder patterns
      if (
        (i === 0 && j === 0) ||
        (i === 0 && j === centers.length - 1) ||
        (i === centers.length - 1 && j === 0)
      ) {
        continue;
      }
      drawAlignmentPattern(modules, isFunction, centers[i], centers[j]);
    }
  }

  // Reserve format info (filled per mask) and version info
  drawFormatInfo(modules, isFunction, ecLevel, 0);
  drawVersionInfo(modules, isFunction, version);

  return { modules, isFunction };
}

function placeDataBits(modules: boolean[][], isFunction: boolean[][], codewords: Uint8Array): void {
  const size = modules.length;
  let bitIndex = 0;
  const totalBits = codewords.length * 8;

  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5; // Skip vertical timing column
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const c = right - j;
        const upward = ((right + 1) & 2) === 0;
        const r = upward ? size - 1 - vert : vert;
        if (!isFunction[r][c]) {
          let dark = false;
          if (bitIndex < totalBits) {
            dark = ((codewords[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1) === 1;
            bitIndex += 1;
          }
          modules[r][c] = dark;
        }
      }
    }
  }
}

function shouldFlipMask(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function applyMask(modules: boolean[][], isFunction: boolean[][], mask: number): boolean[][] {
  const size = modules.length;
  const masked = modules.map((row) => row.slice());
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (!isFunction[r][c] && shouldFlipMask(mask, r, c)) {
        masked[r][c] = !masked[r][c];
      }
    }
  }
  return masked;
}

function computePenalty(modules: boolean[][]): number {
  const size = modules.length;
  let penalty = 0;

  // Rule 1: Adjacent modules in row/column in same color
  for (let r = 0; r < size; r++) {
    let runColor = modules[r][0];
    let runLen = 1;
    for (let c = 1; c < size; c++) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += runLen - 2;
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += runLen - 2;
  }
  for (let c = 0; c < size; c++) {
    let runColor = modules[0][c];
    let runLen = 1;
    for (let r = 1; r < size; r++) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += runLen - 2;
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += runLen - 2;
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const color = modules[r][c];
      if (
        color === modules[r][c + 1] &&
        color === modules[r + 1][c] &&
        color === modules[r + 1][c + 1]
      ) {
        penalty += 3;
      }
    }
  }

  // Rule 3: Finder-like 1:1:3:1:1 patterns
  const matchPattern = (arr: boolean[]): number => {
    let count = 0;
    for (let i = 0; i <= arr.length - 11; i++) {
      const p1 =
        arr[i] &&
        !arr[i + 1] &&
        arr[i + 2] &&
        arr[i + 3] &&
        arr[i + 4] &&
        !arr[i + 5] &&
        arr[i + 6] &&
        !arr[i + 7] &&
        !arr[i + 8] &&
        !arr[i + 9] &&
        !arr[i + 10];
      const p2 =
        !arr[i] &&
        !arr[i + 1] &&
        !arr[i + 2] &&
        !arr[i + 3] &&
        arr[i + 4] &&
        !arr[i + 5] &&
        arr[i + 6] &&
        arr[i + 7] &&
        arr[i + 8] &&
        !arr[i + 9] &&
        arr[i + 10];
      if (p1 || p2) count += 1;
    }
    return count;
  };
  for (let r = 0; r < size; r++) {
    penalty += matchPattern(modules[r]) * 40;
  }
  const col = new Array<boolean>(size);
  for (let c = 0; c < size; c++) {
    for (let r = 0; r < size; r++) col[r] = modules[r][c];
    penalty += matchPattern(col) * 40;
  }

  // Rule 4: Balance of dark and light modules
  let darkCount = 0;
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c]) darkCount += 1;
    }
  }
  const total = size * size;
  const k = Math.floor(Math.abs(darkCount * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

/**
 * Encode a UTF-8 string into a QR code boolean matrix (true = dark module).
 */
export function encodeQrMatrix(text: string, ecLevel: QrErrorCorrectionLevel = 'M'): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const version = selectVersion(bytes.length, ecLevel);
  const dataCodewords = encodeDataCodewords(bytes, version, ecLevel);
  const finalCodewords = interleaveCodewords(dataCodewords, version, ecLevel);

  const { modules: baseModules, isFunction } = buildFunctionTemplate(version, ecLevel);
  placeDataBits(baseModules, isFunction, finalCodewords);

  let bestMask = 0;
  let bestPenalty = Infinity;
  let bestModules = baseModules;

  for (let mask = 0; mask < 8; mask++) {
    const candidate = applyMask(baseModules, isFunction, mask);
    drawFormatInfo(candidate, isFunction.map((row) => row.slice()), ecLevel, mask);
    const penalty = computePenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  return {
    version,
    size: bestModules.length,
    ecLevel,
    mask: bestMask,
    modules: bestModules,
  };
}

/**
 * Convert a QR matrix into a compact SVG `<path d="...">` string covering all dark modules.
 */
export function getQrSvgPathData(modules: boolean[][], margin = 4): string {
  const parts: string[] = [];
  const size = modules.length;
  for (let r = 0; r < size; r++) {
    let c = 0;
    while (c < size) {
      if (!modules[r][c]) {
        c += 1;
        continue;
      }
      const start = c;
      while (c < size && modules[r][c]) {
        c += 1;
      }
      const runWidth = c - start;
      parts.push(`M${start + margin},${r + margin}h${runWidth}v1h-${runWidth}z`);
    }
  }
  return parts.join('');
}

function escapeXmlAttr(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Render a UTF-8 string directly as a standalone, self-contained SVG QR code string.
 */
export function renderQrSvg(text: string, options: QrSvgOptions = {}): string {
  const ecLevel = options.ecLevel ?? 'M';
  const margin = Math.max(0, Math.floor(options.margin ?? 4));
  const fgColor = options.fgColor ?? '#000000';
  const bgColor = options.bgColor ?? '#FFFFFF';
  const matrix = encodeQrMatrix(text, ecLevel);
  const viewBoxSize = matrix.size + margin * 2;
  const displaySize = options.size ?? 220;
  const pathData = getQrSvgPathData(matrix.modules, margin);
  const titleMarkup = options.title ? `<title>${escapeXmlAttr(options.title)}</title>` : '';

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${viewBoxSize} ${viewBoxSize}" width="${displaySize}" height="${displaySize}" shape-rendering="crispEdges" role="img">`,
    titleMarkup,
    `<rect width="${viewBoxSize}" height="${viewBoxSize}" fill="${escapeXmlAttr(bgColor)}"/>`,
    `<path d="${pathData}" fill="${escapeXmlAttr(fgColor)}"/>`,
    `</svg>`,
  ].join('');
}
