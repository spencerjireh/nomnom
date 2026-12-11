// Draws the app's PNG icons from the mark in public/favicon.svg. Run after
// changing the mark:  node tools/gen-icons.mjs
//
// Uses the Chromium that Playwright already installs for the browser tests,
// so there is no image library to add. The results are committed.

import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";

const MARK =
  '<path d="M10.5 23V10.5M10.5 15.5c0-3 2.3-5 5.5-5s5.5 2 5.5 5V23" fill="none" stroke="#fff" ' +
  'stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/>';

// `radius` rounds the corners (0 = the platform crops it itself); `scale`
// shrinks the mark so a maskable icon survives a circular crop.
const ICONS = [
  { file: "public/icons/icon-192.png", size: 192, radius: 7, scale: 1 },
  { file: "public/icons/icon-512.png", size: 512, radius: 7, scale: 1 },
  { file: "public/icons/maskable-512.png", size: 512, radius: 0, scale: 0.72 },
  { file: "public/apple-touch-icon.png", size: 180, radius: 0, scale: 0.86 },
];

mkdirSync("public/icons", { recursive: true });
const browser = await chromium.launch();
for (const icon of ICONS) {
  const page = await browser.newPage({ viewport: { width: icon.size, height: icon.size } });
  const shift = (16 * (1 - icon.scale)).toFixed(3);
  await page.setContent(
    `<body style="margin:0;background:transparent"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" ` +
      `width="${icon.size}" height="${icon.size}" style="display:block">` +
      `<rect width="32" height="32" rx="${icon.radius}" fill="#0f6e64"/>` +
      `<g transform="translate(${shift} ${shift}) scale(${icon.scale})">${MARK}</g></svg></body>`,
  );
  await page.screenshot({ path: icon.file, omitBackground: true });
  await page.close();
  console.log("wrote", icon.file);
}
await browser.close();
