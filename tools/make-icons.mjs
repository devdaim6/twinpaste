// Generates the app icons (PNG + SVG) with zero dependencies.
// Usage: node tools/make-icons.mjs
import { writeFileSync, mkdirSync } from 'node:fs';
import { deflateSync } from 'node:zlib';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', 'web', 'icons');
mkdirSync(OUT, { recursive: true });

const BG = [0x1f, 0x6b, 0x52];
const FG = [0xff, 0xfe, 0xfc];

// Shapes in unit space: [x0, y0, x1, y1, radius]
const BOARD_OUT = [0.28, 0.24, 0.72, 0.8, 0.07];
const BOARD_IN = [0.335, 0.295, 0.665, 0.745, 0.025];
const TAB = [0.39, 0.17, 0.61, 0.31, 0.045];
const LINES = [[0.39, 0.43, 0.61, 0.48, 0.025], [0.39, 0.55, 0.54, 0.6, 0.025]];

function inRRect(x, y, [x0, y0, x1, y1, r]) {
  if (x < x0 || x > x1 || y < y0 || y > y1) return false;
  const cx = Math.min(Math.max(x, x0 + r), x1 - r);
  const cy = Math.min(Math.max(y, y0 + r), y1 - r);
  return (x - cx) ** 2 + (y - cy) ** 2 <= r * r;
}

function glyph(x, y) {
  return (inRRect(x, y, BOARD_OUT) && !inRRect(x, y, BOARD_IN)) || inRRect(x, y, TAB) || LINES.some((l) => inRRect(x, y, l));
}

// maskable: full-bleed background, glyph shrunk into the 80% safe zone.
function render(size, { rounded = true, maskable = false } = {}) {
  const S = 4; // supersampling
  const px = Buffer.alloc(size * size * 4);
  for (let py = 0; py < size; py++) {
    for (let pxi = 0; pxi < size; pxi++) {
      let bg = 0, fg = 0;
      for (let sy = 0; sy < S; sy++) {
        for (let sx = 0; sx < S; sx++) {
          const u = (pxi + (sx + 0.5) / S) / size;
          const v = (py + (sy + 0.5) / S) / size;
          const inBg = rounded ? inRRect(u, v, [0, 0, 1, 1, 0.22]) : true;
          if (!inBg) continue;
          bg++;
          const k = maskable ? 0.78 : 1;
          if (glyph((u - 0.5) / k + 0.5, (v - 0.5) / k + 0.5)) fg++;
        }
      }
      const n = S * S;
      const i = (py * size + pxi) * 4;
      const a = bg / n;
      const t = bg ? fg / bg : 0;
      for (let c = 0; c < 3; c++) px[i + c] = Math.round(BG[c] * (1 - t) + FG[c] * t);
      px[i + 3] = Math.round(a * 255);
    }
  }
  return png(size, px);
}

function crc32(buf) {
  let c = ~0;
  for (const b of buf) {
    c ^= b;
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return ~c >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const td = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(td));
  return Buffer.concat([len, td, crc]);
}

function png(size, rgba) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    rgba.copy(raw, y * (size * 4 + 1) + 1, y * size * 4, (y + 1) * size * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

const hex = (c) => '#' + c.map((v) => v.toString(16).padStart(2, '0')).join('');
const rr = ([x0, y0, x1, y1, r], extra = '') =>
  `<rect x="${x0 * 100}" y="${y0 * 100}" width="${((x1 - x0) * 100).toFixed(1)}" height="${((y1 - y0) * 100).toFixed(1)}" rx="${r * 100}"${extra}/>`;
const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100">
<rect width="100" height="100" rx="22" fill="${hex(BG)}"/>
<g fill="${hex(FG)}">
<path fill-rule="evenodd" d="${ringPath()}"/>
${rr(TAB)}
${LINES.map((l) => rr(l)).join('\n')}
</g>
</svg>
`;

function ringPath() {
  const p = ([x0, y0, x1, y1, r]) => {
    [x0, y0, x1, y1, r] = [x0, y0, x1, y1, r].map((v) => +(v * 100).toFixed(2));
    return `M${x0 + r} ${y0}H${x1 - r}A${r} ${r} 0 0 1 ${x1} ${y0 + r}V${y1 - r}A${r} ${r} 0 0 1 ${x1 - r} ${y1}H${x0 + r}A${r} ${r} 0 0 1 ${x0} ${y1 - r}V${y0 + r}A${r} ${r} 0 0 1 ${x0 + r} ${y0}Z`;
  };
  return p(BOARD_OUT) + p(BOARD_IN);
}

writeFileSync(join(OUT, 'icon.svg'), svg);
writeFileSync(join(OUT, 'icon-192.png'), render(192));
writeFileSync(join(OUT, 'icon-512.png'), render(512));
writeFileSync(join(OUT, 'icon-512-maskable.png'), render(512, { rounded: false, maskable: true }));
writeFileSync(join(OUT, 'apple-touch-icon.png'), render(180, { rounded: false })); // iOS rounds it itself
console.log('icons written to', OUT);
