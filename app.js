import {
  generateTOTP,
  parseInput,
  remainingSeconds,
} from "./totp.js";
import { parseHash } from "./share.js";

const $ = (id) => document.getElementById(id);

const els = {
  input: $("secret-input"),
  error: $("secret-error"),
  invalidBadge: $("invalid-badge"),
  loadError: $("load-error"),
  privateErrorCard: $("private-error-card"),
  privateErrorTitle: $("private-error-title"),
  privateErrorText: $("private-error-text"),
  clear: $("btn-clear"),
  paste: $("btn-paste"),
  scan: $("btn-scan"),
  upload: $("btn-upload"),
  file: $("qr-file"),
  code: $("totp-code"),
  copy: $("btn-copy"),
  copyLabel: $("copy-label"),
  meta: $("code-meta"),
  accountLabel: $("account-label"),
  tokenLabel: $("token-label-text"),
  seconds: $("countdown-seconds"),
  bar: $("countdown-bar"),
  panel: $("pane-output"),
  next: $("next-code"),
  nextValue: $("next-code-value"),
  status: $("live-status"),
  theme: $("btn-theme"),
  modal: $("camera-modal"),
  video: $("camera-video"),
  cameraClose: $("btn-camera-close"),
  cameraStatus: $("camera-status"),
};

const IDLE_TEXT = "– – –  – – –";

const MESSAGES = {
  "invalid-base32":
    "La clave no está en formato Base32. Revisa que solo tenga letras A–Z y números 2–7.",
  "invalid-uri": "Ese enlace otpauth no se pudo leer. Revisa que esté completo.",
  "not-totp":
    "Este enlace no es de tipo TOTP. Esta herramienta solo genera códigos basados en el tiempo.",
  "missing-secret": "El enlace no trae una clave secreta.",
  "unsupported-algorithm":
    "Ese algoritmo no está soportado. Se aceptan SHA-1, SHA-256 y SHA-512.",
  "invalid-digits": "El enlace pide una cantidad de dígitos que no se puede usar (tiene que ser 6, 7 u 8).",
  "invalid-period": "El periodo del enlace no es válido.",
  "invalid-link": "Este enlace no es válido o está incompleto.",
};

let config = null;
let lastCode = "";
let copyTimer = 0;
let cameraStream = null;
let cameraLoop = 0;
let scanBusy = false;
let linkMode = false; // enlace compartido (#k=...) o privado (/c/..., ?id=)
let privateMode = false;
let privateToken = null;
let privateState = {
  label: "",
  period: 30,
  expiresAtMs: 0,
  fetching: false,
  fatalError: false,
  retryAfterMs: 0,
};

/* ---------- Tema ---------- */

function preferredTheme() {
  try {
    const saved = localStorage.getItem("codigo-2fa-theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    /* ignore */
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function syncThemeButton() {
  const dark = preferredTheme() === "dark";
  els.theme.setAttribute("aria-pressed", dark ? "true" : "false");
  els.theme.setAttribute("aria-label", dark ? "Cambiar a apariencia clara" : "Cambiar a apariencia oscura");
  els.theme.title = dark ? "Apariencia clara" : "Apariencia oscura";
}

function initTheme() {
  try {
    const saved = localStorage.getItem("codigo-2fa-theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  } catch {
    /* ignore */
  }
  syncThemeButton();
}

function toggleTheme() {
  const next = preferredTheme() === "dark" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  try {
    localStorage.setItem("codigo-2fa-theme", next);
  } catch {
    /* ignore */
  }
  syncThemeButton();
}

/* ---------- Utilidades ---------- */

function announce(text) {
  els.status.textContent = text;
}

function showError(code) {
  const text = MESSAGES[code] || (linkMode ? MESSAGES["invalid-link"] : "No se pudo leer esa clave.");
  if (linkMode) {
    els.loadError.textContent = text;
    els.loadError.hidden = false;
  } else {
    els.error.textContent = text;
    els.error.hidden = false;
    els.invalidBadge.hidden = false;
    els.input.setAttribute("aria-invalid", "true");
  }
}

function clearError() {
  els.error.textContent = "";
  els.error.hidden = true;
  els.invalidBadge.hidden = true;
  els.loadError.textContent = "";
  els.loadError.hidden = true;
  els.input.removeAttribute("aria-invalid");
}

function formatCode(code) {
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  if (code.length === 7) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  return code;
}

function formatMeta(cfg) {
  const parts = [];
  if (cfg.algorithm && cfg.algorithm !== "SHA-1") parts.push(cfg.algorithm);
  if (cfg.digits && cfg.digits !== 6) parts.push(`${cfg.digits} dígitos`);
  if (cfg.period && cfg.period !== 30) parts.push(`cada ${cfg.period} s`);
  return parts.join(" · ");
}

function displayLabel(cfg) {
  if (!cfg) return "";
  const name = (cfg.account || "").trim();
  const issuer = (cfg.issuer || "").trim();
  if (name && issuer && name !== issuer) return `${issuer} · ${name}`;
  return name || issuer;
}

function setAccountLabel(text) {
  els.accountLabel.textContent = text || "";
  els.accountLabel.hidden = !text;
}

function setMeta(text) {
  els.meta.textContent = text || "";
  els.meta.hidden = !text;
}

function setIdleCountdown() {
  els.seconds.textContent = "30";
  els.bar.style.transform = "scaleX(1)";
  els.panel.classList.remove("is-urgent");
}

function setIdleCode() {
  lastCode = "";
  els.code.textContent = IDLE_TEXT;
  els.code.classList.add("is-idle");
  els.code.disabled = true;
  els.copy.disabled = true;
  setMeta("");
  els.next.hidden = true;
  setIdleCountdown();
  els.copyLabel.textContent = "Copiar código";
  els.copy.classList.remove("is-copied");
}

function setLinkMode(on) {
  linkMode = Boolean(on);
  document.body.classList.toggle("is-link", linkMode);
}

/* ---------- Generación local ---------- */

async function applyConfig(next, { announceReady = false } = {}) {
  config = next;
  if (!config) {
    clearError();
    setIdleCode();
    if (!linkMode) setAccountLabel("");
    return;
  }
  try {
    const opts = {
      algorithm: config.algorithm,
      digits: config.digits,
      period: config.period,
    };
    const code = await generateTOTP(config.secret, opts);
    clearError();
    lastCode = code;
    els.code.textContent = formatCode(code);
    els.code.classList.remove("is-idle");
    els.code.disabled = false;
    els.copy.disabled = false;
    const label = displayLabel(config);
    setAccountLabel(linkMode ? label : "");
    setMeta(formatMeta(config));
    updateCountdown();
    await updateNextCode();
    if (announceReady) {
      announce(label ? `Código generado para ${label}.` : "Código de verificación generado.");
    }
  } catch (err) {
    config = null;
    setIdleCode();
    showError(err.code || "invalid-base32");
  }
}

async function updateNextCode() {
  if (!config || privateMode) {
    els.next.hidden = true;
    return;
  }
  const period = config.period || 30;
  try {
    const next = await generateTOTP(config.secret, {
      algorithm: config.algorithm,
      digits: config.digits,
      period,
      timestamp: Date.now() + period * 1000,
    });
    els.nextValue.textContent = formatCode(next);
    els.next.hidden = false;
  } catch {
    els.next.hidden = true;
  }
}

function readInput() {
  if (linkMode) return;
  els.clear.hidden = !els.input.value;
  const raw = els.input.value;
  if (!String(raw).trim()) {
    clearError();
    applyConfig(null);
    return;
  }
  try {
    applyConfig(parseInput(raw));
  } catch (err) {
    config = null;
    setIdleCode();
    showError(err.code || "invalid-base32");
  }
}

function fillSecret(value) {
  els.input.value = value;
  readInput();
  els.input.focus();
}

function updateCountdown() {
  if (!config) return;
  const period = config.period || 30;
  const remaining = remainingSeconds(period);
  const ratio = remaining / period;
  els.seconds.textContent = String(remaining);
  els.bar.style.transform = `scaleX(${ratio})`;
  els.panel.classList.toggle("is-urgent", remaining <= 5);
}

async function tick() {
  if (privateMode) {
    tickPrivate();
    return;
  }
  if (!config) return;
  try {
    const code = await generateTOTP(config.secret, {
      algorithm: config.algorithm,
      digits: config.digits,
      period: config.period,
    });
    if (code !== lastCode) {
      lastCode = code;
      els.code.textContent = formatCode(code);
      announce("El código se actualizó.");
      updateNextCode();
    }
    updateCountdown();
  } catch {
    /* already surfaced on input */
  }
}

/* ---------- Copiar ---------- */

async function copyText(value) {
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    const tmp = document.createElement("textarea");
    tmp.value = value;
    tmp.setAttribute("readonly", "");
    tmp.style.position = "fixed";
    tmp.style.left = "-9999px";
    document.body.appendChild(tmp);
    tmp.select();
    document.execCommand("copy");
    tmp.remove();
  }
}

async function copyCode() {
  if (!lastCode) return;
  await copyText(lastCode);
  els.copy.classList.add("is-copied");
  els.copyLabel.textContent = "¡Copiado!";
  announce("Código copiado al portapapeles.");
  window.clearTimeout(copyTimer);
  copyTimer = window.setTimeout(() => {
    els.copy.classList.remove("is-copied");
    els.copyLabel.textContent = "Copiar código";
  }, 1800);
}

async function pasteKey() {
  try {
    if (navigator.clipboard && navigator.clipboard.readText) {
      const text = await navigator.clipboard.readText();
      if (text && text.trim()) {
        fillSecret(text.trim());
        announce("Clave pegada.");
        return;
      }
    }
  } catch {
    /* sin permiso: se pide pegar a mano */
  }
  els.input.focus();
  announce("Mantén presionado el recuadro y elige Pegar.");
}

/* ---------- Enlaces compartidos #k=... ---------- */

async function applyLocationHash() {
  if (privateMode) return;
  let parsed = null;
  try {
    parsed = parseHash(location.hash);
  } catch (err) {
    setLinkMode(true);
    config = null;
    setIdleCode();
    setAccountLabel("");
    showError(err.code || "invalid-link");
    announce("No se pudo leer el enlace.");
    return;
  }

  if (!parsed) {
    if (linkMode) {
      setLinkMode(false);
      els.input.value = "";
      els.clear.hidden = true;
      clearError();
      await applyConfig(null);
    }
    return;
  }

  // Enlace compartido #k=...: se rellena el recuadro con la clave y se muestra el código.
  setLinkMode(false);
  els.input.value = parsed.secret;
  els.clear.hidden = false;
  await applyConfig(parsed, { announceReady: true });
}

/* ---------- Lectura de QR ---------- */

async function decodeQrFromSource(source) {
  if ("BarcodeDetector" in window) {
    try {
      const detector = new BarcodeDetector({ formats: ["qr_code"] });
      const codes = await detector.detect(source);
      if (codes && codes.length && codes[0].rawValue) {
        return codes[0].rawValue;
      }
    } catch {
      /* fallback to jsQR */
    }
  }
  if (typeof window.jsQR !== "function") return null;
  const width = source.videoWidth || source.naturalWidth || source.width || 0;
  const height = source.videoHeight || source.naturalHeight || source.height || 0;
  if (!width || !height) return null;
  const canvas = document.createElement("canvas");
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(source, 0, 0, width, height);
  const imageData = ctx.getImageData(0, 0, width, height);
  const result = window.jsQR(imageData.data, width, height, { inversionAttempts: "attemptBoth" });
  return result && result.data ? result.data : null;
}

async function loadImageFile(file) {
  if (typeof createImageBitmap === "function") {
    try {
      return await createImageBitmap(file);
    } catch {
      /* fall through */
    }
  }
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    img.src = url;
    await img.decode();
    return img;
  } finally {
    URL.revokeObjectURL(url);
  }
}

function handleQrValue(value) {
  if (!value) throw Object.assign(new Error("qr-not-found"), { code: "qr-not-found" });
  fillSecret(value.trim());
  announce("Se leyó el código QR.");
}

function showInputError(text) {
  els.error.textContent = text;
  els.error.hidden = false;
}

async function onUpload(file) {
  if (!file) return;
  try {
    const image = await loadImageFile(file);
    const value = await decodeQrFromSource(image);
    if (image.close) image.close();
    if (!value) {
      showInputError("No se encontró un código QR en esa imagen.");
      return;
    }
    handleQrValue(value);
  } catch {
    showInputError("No se pudo leer la imagen. Prueba con otra foto del código QR.");
  }
}

function stopCamera() {
  if (cameraLoop) {
    cancelAnimationFrame(cameraLoop);
    cameraLoop = 0;
  }
  if (cameraStream) {
    for (const track of cameraStream.getTracks()) track.stop();
    cameraStream = null;
  }
  els.video.srcObject = null;
  els.modal.hidden = true;
  document.body.classList.remove("modal-open");
  els.scan.setAttribute("aria-expanded", "false");
}

async function scanFrame() {
  if (els.modal.hidden) return;
  if (!cameraStream || scanBusy) {
    cameraLoop = requestAnimationFrame(scanFrame);
    return;
  }
  if (els.video.readyState >= 2) {
    scanBusy = true;
    try {
      const value = await decodeQrFromSource(els.video);
      if (value) {
        handleQrValue(value);
        stopCamera();
        scanBusy = false;
        return;
      }
    } catch {
      /* keep scanning */
    }
    scanBusy = false;
  }
  cameraLoop = requestAnimationFrame(scanFrame);
}

async function startCamera() {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    showInputError("Este dispositivo o navegador no permite usar la cámara. Puedes subir una imagen del QR.");
    return;
  }
  try {
    cameraStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: "environment" } },
      audio: false,
    });
  } catch {
    showInputError("No se pudo usar la cámara. Revisa el permiso del navegador o sube una imagen del QR.");
    return;
  }
  clearError();
  els.modal.hidden = false;
  document.body.classList.add("modal-open");
  els.scan.setAttribute("aria-expanded", "true");
  els.video.srcObject = cameraStream;
  try {
    await els.video.play();
  } catch {
    /* autoplay may require a gesture; we already had one */
  }
  els.cameraStatus.textContent = "Encuadra el código QR dentro del recuadro.";
  els.cameraClose.focus();
  cameraLoop = requestAnimationFrame(scanFrame);
}

/* ---------- Enlaces privados (/c/<id>, ?id=<id>) ---------- */

function extractPrivateLinkId() {
  const params = new URLSearchParams(location.search);
  const qId = (params.get("id") || "").trim();
  if (qId) return qId;
  const match = location.pathname.match(/^\/c\/([A-Za-z0-9_-]{6,64})\/?$/);
  return match ? match[1] : null;
}

function showPrivateError(title, text) {
  document.body.classList.add("is-private-error");
  els.privateErrorTitle.textContent = title;
  els.privateErrorText.textContent = text;
  els.privateErrorCard.hidden = false;
  setAccountLabel("");
  els.copy.disabled = true;
  els.code.disabled = true;
  lastCode = "";
  announce(`${title}. ${text}`);
}

function clearPrivateError() {
  document.body.classList.remove("is-private-error");
  els.privateErrorCard.hidden = true;
  els.privateErrorTitle.textContent = "";
  els.privateErrorText.textContent = "";
}

function updatePrivateCountdown() {
  if (!privateState.expiresAtMs) return;
  const period = privateState.period || 30;
  const msLeft = Math.max(0, privateState.expiresAtMs - Date.now());
  const remaining = Math.min(period, Math.max(1, Math.ceil(msLeft / 1000)));
  const ratio = Math.min(1, Math.max(0, msLeft / (period * 1000)));
  els.seconds.textContent = String(remaining);
  els.bar.style.transform = `scaleX(${ratio})`;
  els.panel.classList.toggle("is-urgent", remaining <= 5);
}

async function fetchPrivateCode() {
  if (!privateToken || privateState.fetching || privateState.fatalError) return;
  privateState.fetching = true;
  try {
    const res = await fetch(`/api/code?id=${encodeURIComponent(privateToken)}`, {
      cache: "no-store",
      credentials: "omit",
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      if (res.status === 403) {
        privateState.fatalError = true;
        showPrivateError("Acceso restringido", data.error || "No tienes permiso para consultar este enlace.");
        return;
      }
      if (res.status === 410) {
        privateState.fatalError = true;
        showPrivateError("Enlace desactivado", data.error || "Este enlace fue desactivado por el administrador.");
        return;
      }
      if (res.status === 404) {
        privateState.fatalError = true;
        showPrivateError("Enlace no encontrado", data.error || "Este enlace no existe o fue eliminado.");
        return;
      }
      privateState.retryAfterMs = Date.now() + 3000;
      els.loadError.textContent = data.error || "No se pudo obtener el código. Reintentando…";
      els.loadError.hidden = false;
      return;
    }

    clearPrivateError();
    clearError();
    const label = data.label || "Tu código de verificación";
    const period = Number(data.period) || 30;
    const remaining = Math.max(1, Number(data.remainingSeconds) || period);
    const code = String(data.code || "");

    privateState.label = label;
    privateState.period = period;
    privateState.expiresAtMs = Date.now() + remaining * 1000;
    privateState.retryAfterMs = 0;

    setAccountLabel(label);
    setMeta(period === 30 ? "" : `cada ${period} s`);

    if (code && code !== lastCode) {
      lastCode = code;
      els.code.textContent = formatCode(code);
      els.code.classList.remove("is-idle");
      els.code.disabled = false;
      els.copy.disabled = false;
      announce(`Código actualizado para ${label}.`);
    }
    updatePrivateCountdown();
  } catch {
    privateState.retryAfterMs = Date.now() + 3000;
    els.loadError.textContent = "Error de conexión al consultar el código. Reintentando…";
    els.loadError.hidden = false;
  } finally {
    privateState.fetching = false;
  }
}

function tickPrivate() {
  if (privateState.fatalError) return;
  const now = Date.now();
  if (privateState.retryAfterMs && now >= privateState.retryAfterMs) {
    privateState.retryAfterMs = 0;
    fetchPrivateCode();
    return;
  }
  if (privateState.expiresAtMs) {
    updatePrivateCountdown();
    if (now >= privateState.expiresAtMs + 150 && !privateState.fetching) {
      fetchPrivateCode();
    }
  }
}

function startPrivateMode(token) {
  privateMode = true;
  privateToken = token;
  setLinkMode(true);
  els.code.textContent = IDLE_TEXT;
  els.code.classList.add("is-idle");
  els.code.disabled = true;
  els.copy.disabled = true;
  els.next.hidden = true;
  setAccountLabel("Cargando código…");
  setMeta("");
  fetchPrivateCode();
}

document.addEventListener("visibilitychange", () => {
  if (
    privateMode &&
    !privateState.fatalError &&
    document.visibilityState === "visible" &&
    (!privateState.expiresAtMs || Date.now() >= privateState.expiresAtMs)
  ) {
    fetchPrivateCode();
  }
});

/* ---------- Eventos ---------- */

els.input.addEventListener("input", readInput);
els.input.addEventListener("paste", () => {
  window.setTimeout(readInput, 0);
});
els.clear.addEventListener("click", () => {
  fillSecret("");
  announce("Se limpió la clave.");
});
els.paste.addEventListener("click", pasteKey);
els.copy.addEventListener("click", copyCode);
els.code.addEventListener("click", copyCode);
els.upload.addEventListener("click", () => els.file.click());
els.file.addEventListener("change", () => {
  const file = els.file.files && els.file.files[0];
  els.file.value = "";
  onUpload(file);
});
els.scan.addEventListener("click", startCamera);
els.cameraClose.addEventListener("click", stopCamera);
els.modal.addEventListener("click", (event) => {
  if (event.target === els.modal) stopCamera();
});
els.theme.addEventListener("click", toggleTheme);
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !els.modal.hidden) {
    event.preventDefault();
    stopCamera();
  }
});
window.addEventListener("pagehide", stopCamera);
window.addEventListener("hashchange", () => {
  if (!privateMode) applyLocationHash();
});

initTheme();
setIdleCode();
window.setInterval(tick, 200);

const initialPrivateId = extractPrivateLinkId();
if (initialPrivateId) {
  startPrivateMode(initialPrivateId);
} else {
  applyLocationHash();
}
