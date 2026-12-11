// Writes dist/sw.js: tools/service-worker.js with the list of built files and
// a version derived from their names and contents. A small plugin instead of
// a PWA toolkit, so the service worker stays short enough to read in full.

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

// Served by the host with special meaning, or pointless offline.
const SKIP = new Set(["_headers", "sw.js"]);

/** @param {string} dir @returns {string[]} */
function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? walk(path) : [path];
  });
}

/** @returns {import("vite").Plugin} */
export function serviceWorker() {
  let outDir = "dist";
  return {
    name: "nomnom-service-worker",
    apply: "build",
    configResolved(config) {
      outDir = resolve(config.root, config.build.outDir);
    },
    closeBundle() {
      const hash = createHash("sha256");
      const files = walk(outDir)
        .map((path) => ({ path, url: "/" + relative(outDir, path).split(sep).join("/") }))
        .filter((f) => !SKIP.has(f.url.slice(1)) && !f.url.endsWith(".map"))
        .sort((a, b) => (a.url < b.url ? -1 : 1));
      for (const f of files) hash.update(f.url).update(readFileSync(f.path));
      const source = readFileSync(fileURLToPath(new URL("./service-worker.js", import.meta.url)), "utf8")
        .replace("__VERSION__", hash.digest("hex").slice(0, 12))
        .replace("__FILES__", JSON.stringify(files.map((f) => f.url)));
      writeFileSync(join(outDir, "sw.js"), source);
    },
  };
}
