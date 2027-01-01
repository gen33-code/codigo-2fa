import {
  generateTOTP,
  parseInput,
  remainingSeconds,
} from "./totp.js";
import { buildShareUrl, parseHash } from "./share.js";
import { apiUrl, backendUnavailableMessage, isGitHubPagesHost, isNativeApp, siteBase } from "./paths.js";

const PERSIST_KEY = "codigo-2fa-accounts";
const PERSIST_FLAG = "codigo-2fa-persist";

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
let generation = 0;
let accounts = [];
let activeAccountId = null;
let persistSecrets = false;
let addingAccount = false;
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
  $("share-box").hidden = true;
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

function bumpGeneration() {
  generation += 1;
  return generation;
}

function accountIdFor(cfg) {
  return [cfg.secret, cfg.algorithm, cfg.digits, cfg.period, cfg.issuer || "", cfg.account || ""].join("|");
}

function persistAccountsIfNeeded() {
  try {
    localStorage.setItem(PERSIST_FLAG, persistSecrets ? "1" : "0");
    if (!persistSecrets) {
      localStorage.removeItem(PERSIST_KEY);
      return;
    }
    const payload = accounts.map((item) => ({
      secret: item.config.secret,
      issuer: item.config.issuer || "",
      account: item.config.account || "",
      algorithm: item.config.algorithm,
      digits: item.config.digits,
      period: item.config.period,
    }));
    localStorage.setItem(PERSIST_KEY, JSON.stringify(payload));
  } catch {
    /* ignore quota / private mode */
  }
}

function loadPersistedAccounts() {
  try {
    const storedFlag = localStorage.getItem(PERSIST_FLAG);
    persistSecrets = storedFlag === "1" || (isNativeApp() && storedFlag == null);
    const box = $("persist-secrets");
    if (box) box.checked = persistSecrets;
    if (isNativeApp() && storedFlag == null) persistAccountsIfNeeded();
    if (!persistSecrets) return;
    const raw = localStorage.getItem(PERSIST_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    if (!Array.isArray(parsed)) return;
    accounts = parsed
      .filter((item) => item && item.secret)
      .map((item) => ({
        id: accountIdFor(item),
        config: item,
        lastCode: "",
      }));
  } catch {
    accounts = [];
  }
}

function renderAccounts() {
  const list = $("accounts-list");
  const tools = $("account-tools");
  if (!list || !tools) return;
  const show = !linkMode && !privateMode && accounts.length > 0;
  tools.hidden = !show;
  list.hidden = !show;
  list.innerHTML = "";
  if (!show) return;
  for (const item of accounts) {
    const row = document.createElement("div");
    row.className = "account-row" + (item.id === activeAccountId ? " is-active" : "");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "account-pick";
    const name = displayLabel(item.config) || "Cuenta 2FA";
    btn.textContent = `${name} · ${item.lastCode ? formatCode(item.lastCode) : "······"}`;
    btn.addEventListener("click", () => selectAccount(item.id));
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "btn btn-soft btn-remove-account";
    remove.textContent = "Quitar";
    remove.addEventListener("click", () => removeAccount(item.id));
    row.appendChild(btn);
    row.appendChild(remove);
    list.appendChild(row);
  }
}

async function refreshAccountCodes() {
  const seq = generation;
  await Promise.all(
    accounts.map(async (item) => {
      try {
        item.lastCode = await generateTOTP(item.config.secret, {
          algorithm: item.config.algorithm,
          digits: item.config.digits,
          period: item.config.period,
        });
      } catch {
        item.lastCode = "";
      }
    })
  );
  if (seq !== generation) return;
  renderAccounts();
}

function upsertAccount(cfg) {
  const id = accountIdFor(cfg);
  const existing = accounts.find((item) => item.id === id);
  if (existing) {
    existing.config = cfg;
  } else {
    accounts.push({ id, config: cfg, lastCode: "" });
  }
  activeAccountId = id;
  persistAccountsIfNeeded();
  renderAccounts();
}

function selectAccount(id) {
  const item = accounts.find((acc) => acc.id === id);
  if (!item) return;
  addingAccount = false;
  els.input.value = "";
  els.clear.hidden = true;
  applyConfig(item.config);
}

function removeAccount(id) {
  accounts = accounts.filter((item) => item.id !== id);
  persistAccountsIfNeeded();
  if (activeAccountId === id) {
    const next = accounts[0];
    if (next) applyConfig(next.config);
    else applyConfig(null);
  } else {
    renderAccounts();
  }
}

async function applyConfig(next, { announceReady = false } = {}) {
  const seq = bumpGeneration();
  config = next;
  $("share-box").hidden = true;
  if (!config) {
    clearError();
    setIdleCode();
    if (!linkMode) setAccountLabel("");
    renderAccounts();
    return;
  }
  try {
    const opts = {
      algorithm: config.algorithm,
      digits: config.digits,
      period: config.period,
    };
    const secretUsed = config.secret;
    const code = await generateTOTP(secretUsed, opts);
    if (seq !== generation || !config || config.secret !== secretUsed) return;
    clearError();
    lastCode = code;
    els.code.textContent = formatCode(code);
    els.code.classList.remove("is-idle");
    els.code.disabled = false;
    els.copy.disabled = false;
    $("share-box").hidden = privateMode || linkMode || isNativeApp();
    const label = displayLabel(config);
    setAccountLabel(linkMode ? label : label && accounts.length > 1 ? label : "");
    setMeta(formatMeta(config));
    updateCountdown();
    await updateNextCode(seq);
    if (seq !== generation) return;
    const current = accounts.find((item) => item.id === activeAccountId);
    if (current) current.lastCode = code;
    renderAccounts();
    refreshAccountCodes();
    if (announceReady) {
      announce(label ? `Código generado para ${label}.` : "Código de verificación generado.");
    }
  } catch (err) {
    if (seq !== generation) return;
    config = null;
    setIdleCode();
    showError(err.code || "invalid-base32");
  }
}

async function updateNextCode(seq = generation) {
  if (!config || privateMode) {
    els.next.hidden = true;
    return;
  }
  const period = config.period || 30;
  const secretUsed = config.secret;
  try {
    const next = await generateTOTP(secretUsed, {
      algorithm: config.algorithm,
      digits: config.digits,
      period,
      timestamp: Date.now() + period * 1000,
    });
    if (seq !== generation || !config || config.secret !== secretUsed) return;
    els.nextValue.textContent = formatCode(next);
    els.next.hidden = false;
  } catch {
    if (seq !== generation) return;
    els.next.hidden = true;
  }
}

function readInput() {
  if (linkMode) return;
  els.clear.hidden = !els.input.value;
  const raw = els.input.value;
  if (!String(raw).trim()) {
    clearError();
    if (!addingAccount && accounts.length && activeAccountId) {
      const current = accounts.find((item) => item.id === activeAccountId);
      if (current) {
        applyConfig(current.config);
        return;
      }
    }
    if (!accounts.length) applyConfig(null);
    return;
  }
  try {
    const parsed = parseInput(raw);
    upsertAccount(parsed);
    addingAccount = false;
    applyConfig(parsed);
  } catch (err) {
    bumpGeneration();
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
  const seq = generation;
  const secretUsed = config.secret;
  try {
    const code = await generateTOTP(secretUsed, {
      algorithm: config.algorithm,
      digits: config.digits,
      period: config.period,
    });
    if (seq !== generation || !config || config.secret !== secretUsed) return;
    if (code !== lastCode) {
      lastCode = code;
      els.code.textContent = formatCode(code);
      announce("El código se actualizó.");
      updateNextCode(seq);
      refreshAccountCodes();
    }
    updateCountdown();
  } catch {
    /* already surfaced on input */
  }
}

/* ---------- Copiar ---------- */

async function copyText(value) {
  try {
    if (window.Codigo2FAAndroid && typeof window.Codigo2FAAndroid.copyText === "function") {
      window.Codigo2FAAndroid.copyText(String(value));
      return true;
    }
  } catch {
    /* fallback below */
  }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    /* fallback below */
  }
  const tmp = document.createElement("textarea");
  tmp.value = value;
  tmp.setAttribute("readonly", "");
  tmp.style.position = "fixed";
  tmp.style.left = "-9999px";
  document.body.appendChild(tmp);
  tmp.select();
  let ok = false;
  try {
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  }
  tmp.remove();
  return Boolean(ok);
}

async function copyCode() {
  if (!lastCode) return;
  const ok = await copyText(lastCode);
  if (!ok) {
    announce("No se pudo copiar el código.");
    els.copyLabel.textContent = "No se pudo copiar";
    window.clearTimeout(copyTimer);
    copyTimer = window.setTimeout(() => {
      els.copyLabel.textContent = "Copiar código";
    }, 1800);
    return;
  }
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
    if (window.Codigo2FAAndroid && typeof window.Codigo2FAAndroid.readClipboard === "function") {
      const nativeText = window.Codigo2FAAndroid.readClipboard();
      if (nativeText && String(nativeText).trim()) {
        fillSecret(String(nativeText).trim());
        announce("Clave pegada.");
        return;
      }
    }
  } catch {
    /* sigue con el portapapeles del navegador */
  }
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

/* ---------- Compartir enlace ---------- */

let shareToastTimer = 0;

function showShareToast(text) {
  const toast = $("share-toast");
  window.clearTimeout(shareToastTimer);
  toast.textContent = text;
  toast.hidden = false;
  shareToastTimer = window.setTimeout(() => {
    toast.hidden = true;
    toast.textContent = "";
  }, 2500);
}

function canNativeShare() {
  if (typeof navigator.share !== "function") return false;
  const ua = navigator.userAgent || "";
  const phone = /Android|iPhone|iPad|iPod|Mobile/i.test(ua) ||
    (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const touch = window.matchMedia && window.matchMedia("(pointer: coarse)").matches;
  return Boolean(phone || touch);
}

function currentShareUrl() {
  if (!config || privateMode || linkMode || $("share-box").hidden) return null;
  // Usa la página actual sin parámetros de consulta.
  return buildShareUrl(config, location.href);
}

function fallbackCopyShare(url) {
  const previous = document.activeElement;
  const tmp = document.createElement("textarea");
  tmp.value = url;
  tmp.setAttribute("readonly", "");
  tmp.className = "copy-buffer";
  document.body.appendChild(tmp);
  let ok = false;
  try {
    tmp.select();
    tmp.setSelectionRange(0, tmp.value.length);
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    tmp.remove();
    if (previous && typeof previous.focus === "function") previous.focus({ preventScroll: true });
  }
  return ok;
}

async function copyShareLink(url = currentShareUrl()) {
  if (!url) return;
  let ok = false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(url);
      ok = true;
    }
  } catch {
    ok = false;
  }
  if (!ok) ok = fallbackCopyShare(url);
  showShareToast(ok ? "Link copiado" : "No se pudo copiar el enlace. Inténtalo de nuevo.");
}

async function shareCode() {
  const url = currentShareUrl();
  if (!url) return;
  if (canNativeShare()) {
    const data = { title: "Código 2FA", url };
    let supported = true;
    try {
      if (typeof navigator.canShare === "function") supported = navigator.canShare(data);
    } catch {
      supported = true;
    }
    if (supported) {
      try {
        await navigator.share(data);
        return;
      } catch (err) {
        if (err && err.name === "AbortError") return;
      }
    }
  }
  await copyShareLink(url);
}

$("btn-share-copy").hidden = !canNativeShare();
$("btn-share").addEventListener("click", shareCode);
$("btn-share-copy").addEventListener("click", () => copyShareLink());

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

  // Enlace compartido #k=...: muestra directamente el código, listo para copiar.
  setLinkMode(true);
  els.input.value = "";
  els.clear.hidden = true;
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
  const match = location.pathname.match(/\/c\/([A-Za-z0-9_-]{6,64})\/?$/);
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
    if (isGitHubPagesHost() || isNativeApp()) {
      privateState.fatalError = true;
      showPrivateError("Backend no disponible", backendUnavailableMessage());
      return;
    }
    const res = await fetch(`${apiUrl("/api/code")}?id=${encodeURIComponent(privateToken)}`, {
      cache: "no-store",
      credentials: "omit",
    });
    const contentType = res.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) {
      privateState.fatalError = true;
      showPrivateError("Backend no disponible", backendUnavailableMessage());
      return;
    }
    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      if (res.status === 403) {
        privateState.fatalError = true;
        showPrivateError("Acceso restringido", data.error || "No tienes permiso para consultar este enlace.");
        return;
      }
      if (res.status === 410) {
        privateState.fatalError = true;
        const expired = /expir/i.test(data.error || "");
        showPrivateError(expired ? "Enlace expirado" : "Enlace desactivado", data.error || "Este enlace fue desactivado por el administrador.");
        return;
      }
      if (res.status === 429) {
        privateState.retryAfterMs = Date.now() + 5000;
        els.loadError.textContent = data.error || "Demasiadas consultas. Reintentando…";
        els.loadError.hidden = false;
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
  const privacy = $("private-privacy");
  if (privacy) privacy.hidden = false;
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
  els.input.value = "";
  els.clear.hidden = true;
  if (activeAccountId) removeAccount(activeAccountId);
  else applyConfig(null);
  announce("Se limpió la clave.");
});

const addAccountBtn = $("btn-add-account");
if (addAccountBtn) {
  addAccountBtn.addEventListener("click", () => {
    addingAccount = true;
    els.input.value = "";
    els.clear.hidden = true;
    els.input.focus();
    announce("Pega la clave de la otra cuenta.");
  });
}

const persistBox = $("persist-secrets");
if (persistBox) {
  persistBox.addEventListener("change", () => {
    persistSecrets = persistBox.checked;
    persistAccountsIfNeeded();
    announce(
      persistSecrets
        ? "Las claves se guardarán en este navegador."
        : "Se dejaron de guardar las claves en este navegador."
    );
  });
}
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

function initNativeApp() {
  if (!isNativeApp()) return;
  document.body.classList.add("is-native-app");
  const persistLabel = document.querySelector(".persist-opt span");
  if (persistLabel) persistLabel.textContent = "Recordar las claves en este teléfono";
  const persistNote = $("persist-note");
  if (persistNote) {
    persistNote.textContent =
      "Si activas esta opción, las claves secretas se guardan solo en este teléfono. No se envían a ningún servidor.";
  }
  const privacy = document.querySelector("#privacy-line span");
  if (privacy) {
    privacy.textContent = "La clave se procesa solo en este teléfono y no se envía a ningún servidor.";
  }
}

initTheme();
initNativeApp();
setIdleCode();
window.setInterval(tick, 200);

if (!isNativeApp() && "serviceWorker" in navigator) {
  const swUrl = `${siteBase()}sw.js`;
  navigator.serviceWorker.register(swUrl, { scope: siteBase() }).catch(() => {
    /* offline install is optional */
  });
}

const initialPrivateId = extractPrivateLinkId();
if (initialPrivateId) {
  startPrivateMode(initialPrivateId);
} else {
  applyLocationHash().then(() => {
    if (linkMode || config) return;
    loadPersistedAccounts();
    if (accounts.length) {
      applyConfig(accounts[0].config, { announceReady: true });
    }
  });
}
