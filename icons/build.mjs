// icons/build.mjs — AntiSanction Guard / Nerdy Prince icon set.
// Run from project root: node icons/build.mjs
//
// Concept "The Sentinel Crown": a prince's three-point crown is fused into
// the top edge of a security shield; a keyhole is carved out of the shield's
// core. The 16px master is pure filled mass (no strokes, no <text>, no filters)
// so it survives a browser toolbar. 48 and 128 are authored as independent,
// per-size SVG sources with extra engraved detail (circuit traces, nodes and
// an NP monogram), never as a downscaled copy of the small mark.
//
// Palette is deliberately two colours only: deep slate tile + teal mark.
// All hard edges use integer or half-pixel coordinates and crispEdges.

"use strict";

import sharp from "sharp";
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const OUT = path.dirname(fileURLToPath(import.meta.url));
const SIZES = [16, 48, 128];

const TILE = "#0a0f14";
const TEAL = "#2dd4bf";

// --- 16: toolbar master. Two colours, zero strokes, zero text, zero filters. ---
const icon16 = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <rect width="16" height="16" rx="3.5" fill="${TILE}"/>
  <path shape-rendering="crispEdges" fill="${TEAL}" d="M8 14.5 L3 12.5 L3 5.5 L2.5 2.5 L5.5 4.5 L8 1.5 L10.5 4.5 L13.5 2.5 L13 5.5 L13 12.5 Z"/>
  <circle cx="8" cy="8" r="1.5" fill="${TILE}"/>
  <path shape-rendering="crispEdges" fill="${TILE}" d="M7.5 9 L7 11.5 L9 11.5 L8.5 9 Z"/>
</svg>
`;

// --- 48: same silhouette, engraved circuit traces + terminal nodes. ---
const icon48 = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48">
  <rect width="48" height="48" rx="10.5" fill="${TILE}"/>
  <path shape-rendering="crispEdges" fill="${TEAL}" d="M24 43.5 L9 37.5 L9 16.5 L7.5 7.5 L16.5 13.5 L24 4.5 L31.5 13.5 L40.5 7.5 L39 16.5 L39 37.5 Z"/>
  <circle cx="24" cy="24" r="4.5" fill="${TILE}"/>
  <path shape-rendering="crispEdges" fill="${TILE}" d="M22.5 27 L21 34.5 L27 34.5 L25.5 27 Z"/>
  <g shape-rendering="crispEdges" fill="none" stroke="${TILE}" stroke-width="1">
    <path d="M19 24 H14 V19"/>
    <path d="M29 24 H34 V19"/>
  </g>
  <g shape-rendering="crispEdges" fill="${TEAL}">
    <rect x="13" y="18" width="2" height="2"/>
    <rect x="33" y="18" width="2" height="2"/>
  </g>
</svg>
`;

// --- 128: full brand detail. Circuit traces, terminal nodes, NP engraving. ---
const icon128 = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">
  <rect width="128" height="128" rx="28" fill="${TILE}"/>
  <path shape-rendering="crispEdges" fill="${TEAL}" d="M64 116 L24 100 L24 44 L20 20 L44 36 L64 12 L84 36 L108 20 L104 44 L104 100 Z"/>
  <circle cx="64" cy="64" r="12" fill="${TILE}"/>
  <path shape-rendering="crispEdges" fill="${TILE}" d="M60 72 L56 92 L72 92 L68 72 Z"/>
  <g shape-rendering="crispEdges" fill="none" stroke="${TILE}" stroke-width="2">
    <path d="M49 64 H32 V44"/>
    <path d="M79 64 H96 V44"/>
  </g>
  <g shape-rendering="crispEdges" fill="${TEAL}">
    <rect x="30" y="42" width="4" height="4"/>
    <rect x="94" y="42" width="4" height="4"/>
  </g>
  <g shape-rendering="crispEdges" fill="${TILE}">
    <rect x="52" y="96" width="2" height="14"/>
    <rect x="60" y="96" width="2" height="14"/>
    <rect x="54" y="96" width="2" height="4"/>
    <rect x="56" y="100" width="2" height="4"/>
    <rect x="58" y="104" width="2" height="4"/>
    <rect x="66" y="96" width="2" height="14"/>
    <rect x="66" y="96" width="8" height="4"/>
    <rect x="72" y="100" width="2" height="4"/>
    <rect x="68" y="104" width="6" height="2"/>
  </g>
</svg>
`;

const SOURCES = { 16: icon16, 48: icon48, 128: icon128 };

for (const size of SIZES) {
  const svg = SOURCES[size];
  writeFileSync(path.join(OUT, `icon${size}.svg`), svg, "utf8");
  const info = await sharp(Buffer.from(svg)).png().toFile(path.join(OUT, `icon${size}.png`));
  console.log(`icon${size}.svg + icon${size}.png (${info.width}x${info.height})`);
}