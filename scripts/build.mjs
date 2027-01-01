import { cpSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";

const root = process.cwd();
const out = join(root, "dist");

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const assets = [
  "index.html",
  "admin.html",
  "styles.css",
  "admin.css",
  "app.js",
  "admin.js",
  "totp.js",
  "share.js",
  "favicon.svg",
  "favicon-32.png",
  "apple-touch-icon.png",
  "og.png",
  "robots.txt",
  "vendor",
  "home.css",
  "site-base.js",
  "paths.js",
  "manifest.webmanifest",
  "sw.js",
];

for (const item of assets) {
  const src = join(root, item);
  if (existsSync(src)) {
    cpSync(src, join(out, item), { recursive: true });
  }
}

console.log("Built static assets into dist/");
