import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "android", "app", "src", "main", "assets", "www");

rmSync(out, { recursive: true, force: true });
mkdirSync(out, { recursive: true });

const files = [
  "index.html",
  "home.css",
  "app.js",
  "totp.js",
  "share.js",
  "paths.js",
  "site-base.js",
  "favicon.svg",
  "favicon-32.png",
  "apple-touch-icon.png",
];

for (const item of files) {
  const src = join(root, item);
  if (!existsSync(src)) {
    throw new Error(`Falta el archivo ${item}`);
  }
  cpSync(src, join(out, item));
}

cpSync(join(root, "vendor"), join(out, "vendor"), { recursive: true });

writeFileSync(join(out, "native-flag.js"), "window.__CODIGO_2FA_NATIVE__=true;\n");

const indexPath = join(out, "index.html");
let html = readFileSync(indexPath, "utf8");
if (!html.includes("native-flag.js")) {
  html = html.replace(
    '<script type="module" src="./app.js"></script>',
    '<script src="./native-flag.js"></script>\n    <script type="module" src="./app.js"></script>'
  );
}
html = html.replace(
  /content="default-src 'none';[^"]+"/,
  `content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'none'; connect-src 'none'; worker-src 'none'; manifest-src 'none'; object-src 'none'; base-uri 'self'; form-action 'none'"`
);
html = html.replace("<title>Generador de códigos 2FA online gratis</title>", "<title>Código 2FA</title>");
writeFileSync(indexPath, html);

console.log("Assets de Android copiados en android/app/src/main/assets/www/");
