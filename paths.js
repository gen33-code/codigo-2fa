/** Utilidades de rutas para GitHub Pages (subcarpeta) y Netlify (raíz). */

export function siteBase() {
  if (typeof window !== "undefined" && window.__SITE_BASE__) {
    return window.__SITE_BASE__;
  }
  if (typeof location === "undefined") return "/";
  const path = location.pathname || "/";
  const privateMatch = path.match(/^(.*\/)c\/[A-Za-z0-9_-]{6,64}\/?$/);
  if (privateMatch) return privateMatch[1] || "/";
  if (path.endsWith("/")) return path;
  return path.replace(/\/[^/]+$/, "/");
}

export function apiUrl(path) {
  const clean = String(path || "").replace(/^\//, "");
  return `/${clean}`;
}

export function isGitHubPagesHost(hostname = typeof location !== "undefined" ? location.hostname : "") {
  return /(^|\.)github\.io$/i.test(String(hostname || ""));
}

export function isNativeApp() {
  if (typeof window !== "undefined" && window.__CODIGO_2FA_NATIVE__ === true) return true;
  const ua = typeof navigator !== "undefined" ? navigator.userAgent || "" : "";
  return /Codigo2FAApp\//.test(ua);
}

export function backendUnavailableMessage() {
  if (isNativeApp()) {
    return "Esta aplicación funciona sin conexión. Los enlaces privados y el panel de administración no están disponibles en la app.";
  }
  return "Los enlaces privados y el panel de administración necesitan el backend de Netlify. Esta copia estática (por ejemplo GitHub Pages) solo genera códigos en tu navegador.";
}
