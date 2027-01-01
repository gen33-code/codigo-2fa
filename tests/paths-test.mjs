import { apiUrl, backendUnavailableMessage, isGitHubPagesHost, isNativeApp, siteBase } from "../paths.js";

let failed = 0;
let passed = 0;

function assert(cond, message) {
  if (cond) {
    passed += 1;
    console.log("  ok  " + message);
  } else {
    failed += 1;
    console.error("  FAIL  " + message);
  }
}

console.log("Rutas del sitio y detección de GitHub Pages");
assert(apiUrl("/api/code") === "/api/code", "API queda en la raíz");
assert(isGitHubPagesHost("gen33-code.github.io") === true, "detecta github.io");
assert(isGitHubPagesHost("example.netlify.app") === false, "Netlify no es GitHub Pages");
assert(typeof siteBase() === "string", "siteBase devuelve texto");
assert(isNativeApp() === false, "en Node no es la app nativa");
assert(typeof isNativeApp === "function", "isNativeApp está exportada");
assert(
  backendUnavailableMessage().includes("Netlify"),
  "el mensaje web menciona el backend de Netlify"
);

console.log(`\nResultado: ${passed} ok, ${failed} fallos`);
if (failed) process.exit(1);
