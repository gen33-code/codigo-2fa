const $ = (id) => document.getElementById(id);

const views = {
  loading: $("view-loading"),
  setup: $("view-setup"),
  login: $("view-login"),
  dashboard: $("view-dashboard"),
};

const els = {
  theme: $("btn-theme"),
  logout: $("btn-logout"),
  refresh: $("btn-refresh"),
  toast: $("toast"),

  formSetup: $("form-setup"),
  setupPassword: $("setup-password"),
  setupConfirm: $("setup-password-confirm"),
  setupError: $("setup-error"),
  btnSetup: $("btn-setup-submit"),

  formLogin: $("form-login"),
  loginPassword: $("login-password"),
  loginError: $("login-error"),
  btnLogin: $("btn-login-submit"),

  statToday: $("stat-today"),
  statActive: $("stat-active"),
  statBlocked: $("stat-blocked"),

  formCreateLink: $("form-create-link"),
  linkLabel: $("link-label"),
  linkNote: $("link-note"),
  linkSecret: $("link-secret"),
  createLinkError: $("create-link-error"),
  btnCreateLink: $("btn-create-link"),

  createdBanner: $("created-banner"),
  createdUrl: $("created-url"),
  btnCopyCreated: $("btn-copy-created"),
  btnWaCreated: $("btn-wa-created"),

  linksCount: $("links-count"),
  linksList: $("links-list"),

  filterLink: $("filter-link"),
  filterIp: $("filter-ip"),
  filterStatus: $("filter-status"),
  btnApplyFilters: $("btn-apply-filters"),
  btnClearLogs: $("btn-clear-logs"),
  logsList: $("logs-list"),

  formBlockIp: $("form-block-ip"),
  blockIpInput: $("block-ip-input"),
  blockReasonInput: $("block-reason-input"),
  blockIpError: $("block-ip-error"),
  btnBlockIp: $("btn-block-ip"),
  blocksCount: $("blocks-count"),
  blocksList: $("blocks-list"),
};

let state = {
  links: [],
  logs: [],
  blocks: [],
  activeTab: "links",
};

let toastTimer = 0;

/* Theme */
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
  const current = document.documentElement.getAttribute("data-theme") || preferredTheme();
  const dark = current === "dark";
  els.theme.setAttribute("aria-pressed", dark ? "true" : "false");
  els.theme.setAttribute("aria-label", dark ? "Cambiar a apariencia clara" : "Cambiar a apariencia oscura");
}

function setTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  try {
    localStorage.setItem("codigo-2fa-theme", theme);
  } catch {
    /* ignore */
  }
  syncThemeButton();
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

/* Helpers */
function showToast(message) {
  els.toast.textContent = message;
  els.toast.hidden = false;
  window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    els.toast.hidden = true;
  }, 2600);
}

function showView(name) {
  for (const [key, node] of Object.entries(views)) {
    node.hidden = key !== name;
  }
  els.logout.hidden = name !== "dashboard";
}

function setFieldError(el, msg) {
  if (!msg) {
    el.textContent = "";
    el.hidden = true;
  } else {
    el.textContent = msg;
    el.hidden = false;
  }
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    headers: {
      ...(options.body ? { "content-type": "application/json" } : {}),
      ...(options.headers || {}),
    },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !path.startsWith("/api/admin/auth")) {
    showView("login");
    throw new Error("Sesión expirada. Inicia sesión nuevamente.");
  }
  if (!res.ok) {
    throw new Error(data.error || `Error (${res.status})`);
  }
  return data;
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const tmp = document.createElement("textarea");
    tmp.value = text;
    tmp.setAttribute("readonly", "");
    tmp.style.position = "fixed";
    tmp.style.left = "-9999px";
    document.body.appendChild(tmp);
    tmp.select();
    document.execCommand("copy");
    tmp.remove();
  }
}

function privateLinkUrl(id) {
  return `${location.origin}/c/${encodeURIComponent(id)}`;
}

function whatsappLink(url, label) {
  const text = label
    ? `Aquí tienes tu código 2FA para ${label}: ${url}`
    : `Aquí tienes tu enlace de código 2FA: ${url}`;
  return `https://wa.me/?text=${encodeURIComponent(text)}`;
}

function formatCode(code) {
  if (!code) return "••••••";
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

function formatChileTime(iso) {
  if (!iso) return "Nunca";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat("es-CL", {
    timeZone: "America/Santiago",
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  }).format(d);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/* Auth flow */
async function checkAuth() {
  showView("loading");
  try {
    const info = await api("/api/admin/auth");
    if (!info.configured) {
      showView("setup");
      els.setupPassword.focus();
      return;
    }
    if (!info.authenticated) {
      showView("login");
      els.loginPassword.focus();
      return;
    }
    showView("dashboard");
    await refreshAll();
  } catch (err) {
    showView("login");
    setFieldError(els.loginError, err.message);
  }
}

els.formSetup.addEventListener("submit", async (e) => {
  e.preventDefault();
  setFieldError(els.setupError, "");
  const pwd = els.setupPassword.value;
  const confirm = els.setupConfirm.value;
  if (pwd.length < 6) {
    setFieldError(els.setupError, "La contraseña debe tener al menos 6 caracteres.");
    return;
  }
  if (pwd !== confirm) {
    setFieldError(els.setupError, "Las contraseñas no coinciden.");
    return;
  }
  els.btnSetup.disabled = true;
  try {
    await api("/api/admin/auth", {
      method: "POST",
      body: JSON.stringify({ action: "setup", password: pwd }),
    });
    els.setupPassword.value = "";
    els.setupConfirm.value = "";
    showToast("Contraseña configurada");
    showView("dashboard");
    await refreshAll();
  } catch (err) {
    setFieldError(els.setupError, err.message);
  } finally {
    els.btnSetup.disabled = false;
  }
});

els.formLogin.addEventListener("submit", async (e) => {
  e.preventDefault();
  setFieldError(els.loginError, "");
  const pwd = els.loginPassword.value;
  els.btnLogin.disabled = true;
  try {
    await api("/api/admin/auth", {
      method: "POST",
      body: JSON.stringify({ action: "login", password: pwd }),
    });
    els.loginPassword.value = "";
    showView("dashboard");
    await refreshAll();
  } catch (err) {
    setFieldError(els.loginError, err.message);
  } finally {
    els.btnLogin.disabled = false;
  }
});

els.logout.addEventListener("click", async () => {
  try {
    await api("/api/admin/auth", {
      method: "POST",
      body: JSON.stringify({ action: "logout" }),
    });
  } catch {
    /* ignore */
  }
  showView("login");
  showToast("Sesión cerrada");
});

/* Tabs */
function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle("is-active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  ["links", "logs", "blocks"].forEach((name) => {
    $(`tab-${name}`).hidden = name !== tabName;
  });
}

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

/* Data loading */
async function loadLinks() {
  const data = await api("/api/admin/links");
  state.links = data.links || [];
  renderLinks();
  syncLinkFilterOptions();
}

async function loadLogs() {
  const params = new URLSearchParams();
  if (els.filterLink.value) params.set("linkId", els.filterLink.value);
  if (els.filterIp.value.trim()) params.set("ip", els.filterIp.value.trim());
  if (els.filterStatus.value) params.set("status", els.filterStatus.value);
  const qs = params.toString();
  const data = await api(`/api/admin/logs${qs ? `?${qs}` : ""}`);
  state.logs = data.logs || [];
  if (data.stats) {
    els.statToday.textContent = String(data.stats.totalQueriesToday ?? 0);
    els.statActive.textContent = String(data.stats.activeLinks ?? 0);
    els.statBlocked.textContent = String(data.stats.blockedIps ?? 0);
  }
  renderLogs();
}

async function loadBlocks() {
  const data = await api("/api/admin/blocks");
  state.blocks = data.blocks || [];
  renderBlocks();
}

async function refreshAll() {
  try {
    await Promise.all([loadLinks(), loadLogs(), loadBlocks()]);
  } catch (err) {
    showToast(err.message);
  }
}

/* Render Links */
function syncLinkFilterOptions() {
  const current = els.filterLink.value;
  els.filterLink.innerHTML = "";
  const allOpt = document.createElement("option");
  allOpt.value = "";
  allOpt.textContent = "Todos los enlaces";
  els.filterLink.appendChild(allOpt);
  for (const link of state.links) {
    const opt = document.createElement("option");
    opt.value = link.id;
    opt.textContent = link.label;
    els.filterLink.appendChild(opt);
  }
  els.filterLink.value = current;
}

function renderLinks() {
  els.linksCount.textContent = String(state.links.length);
  els.linksList.innerHTML = "";

  if (!state.links.length) {
    els.linksList.appendChild(
      el("div", "empty-state", "Todavía no has creado ningún enlace privado. Usa el formulario de arriba para crear el primero.")
    );
    return;
  }

  for (const link of state.links) {
    const card = el("article", "item-card");

    const top = el("div", "item-top");
    const left = el("div");
    left.appendChild(el("h3", "item-title", link.label));
    if (link.note) left.appendChild(el("p", "item-note", link.note));
    top.appendChild(left);

    const statusPill = el(
      "span",
      `pill ${link.active ? "pill-ok" : "pill-danger"}`,
      link.active ? "Activo" : "Revocado"
    );
    top.appendChild(statusPill);
    card.appendChild(top);

    const meta = el("div", "meta-row");
    if (link.currentCode) {
      const codeWrap = el("span");
      codeWrap.textContent = "Código: ";
      codeWrap.appendChild(el("span", "code-chip", formatCode(link.currentCode)));
      meta.appendChild(codeWrap);
    }
    meta.appendChild(el("span", "", `Clave: ${link.maskedSecret}`));
    meta.appendChild(el("span", "", `Consultas: ${link.queryCount}`));
    meta.appendChild(el("span", "", `Última: ${formatChileTime(link.lastQueryAt)}`));
    if (link.lastIp) {
      const ipWrap = el("span");
      ipWrap.textContent = "Última IP: ";
      ipWrap.appendChild(el("span", "mono", link.lastIp));
      meta.appendChild(ipWrap);
    }
    card.appendChild(meta);

    const actions = el("div", "item-actions");
    const url = privateLinkUrl(link.id);

    const btnCopy = el("button", "btn btn-secondary btn-sm", "Copiar link");
    btnCopy.type = "button";
    btnCopy.addEventListener("click", async () => {
      await copyText(url);
      showToast(`Enlace de "${link.label}" copiado`);
    });
    actions.appendChild(btnCopy);

    const btnWa = el("a", "btn btn-whatsapp btn-sm", "WhatsApp");
    btnWa.href = whatsappLink(url, link.label);
    btnWa.target = "_blank";
    btnWa.rel = "noopener noreferrer";
    actions.appendChild(btnWa);

    const btnToggle = el(
      "button",
      `btn btn-sm ${link.active ? "btn-ghost" : "btn-primary"}`,
      link.active ? "Revocar" : "Reactivar"
    );
    btnToggle.type = "button";
    btnToggle.addEventListener("click", async () => {
      try {
        await api("/api/admin/links", {
          method: "PATCH",
          body: JSON.stringify({ id: link.id, active: !link.active }),
        });
        showToast(link.active ? "Enlace revocado" : "Enlace reactivado");
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
    actions.appendChild(btnToggle);

    const btnLogs = el("button", "btn btn-ghost btn-sm", "Ver consultas");
    btnLogs.type = "button";
    btnLogs.addEventListener("click", async () => {
      els.filterLink.value = link.id;
      switchTab("logs");
      await loadLogs();
    });
    actions.appendChild(btnLogs);

    const btnDel = el("button", "btn btn-ghost btn-sm danger-text", "Eliminar");
    btnDel.type = "button";
    btnDel.addEventListener("click", async () => {
      if (!window.confirm(`¿Eliminar permanentemente el enlace "${link.label}"?`)) return;
      try {
        await api(`/api/admin/links?id=${encodeURIComponent(link.id)}`, {
          method: "DELETE",
        });
        showToast("Enlace eliminado");
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
    actions.appendChild(btnDel);

    card.appendChild(actions);
    els.linksList.appendChild(card);
  }
}

/* Create link */
els.formCreateLink.addEventListener("submit", async (e) => {
  e.preventDefault();
  setFieldError(els.createLinkError, "");
  els.btnCreateLink.disabled = true;
  try {
    const data = await api("/api/admin/links", {
      method: "POST",
      body: JSON.stringify({
        label: els.linkLabel.value.trim(),
        secret: els.linkSecret.value.trim(),
        note: els.linkNote.value.trim(),
      }),
    });
    const created = data.link;
    const url = privateLinkUrl(created.id);
    els.createdUrl.value = url;
    els.btnWaCreated.href = whatsappLink(url, created.label);
    els.createdBanner.hidden = false;

    els.linkLabel.value = "";
    els.linkNote.value = "";
    els.linkSecret.value = "";
    showToast("Enlace privado creado");
    await refreshAll();
  } catch (err) {
    setFieldError(els.createLinkError, err.message);
  } finally {
    els.btnCreateLink.disabled = false;
  }
});

els.btnCopyCreated.addEventListener("click", async () => {
  if (!els.createdUrl.value) return;
  await copyText(els.createdUrl.value);
  showToast("Enlace copiado");
});

/* Render Logs */
function statusInfo(status) {
  switch (status) {
    case "ok":
      return { text: "OK", cls: "pill-ok" };
    case "blocked_ip":
      return { text: "IP bloqueada", cls: "pill-danger" };
    case "revoked":
      return { text: "Revocado", cls: "pill-warn" };
    case "not_found":
      return { text: "No encontrado", cls: "pill-neutral" };
    default:
      return { text: status || "Desconocido", cls: "pill-neutral" };
  }
}

function renderLogs() {
  els.logsList.innerHTML = "";
  if (!state.logs.length) {
    els.logsList.appendChild(
      el("div", "empty-state", "No hay consultas registradas con estos filtros.")
    );
    return;
  }

  for (const log of state.logs) {
    const card = el("article", "item-card");

    const top = el("div", "item-top");
    const left = el("div");
    left.appendChild(el("h3", "item-title", log.label || log.linkId || "Consulta"));
    left.appendChild(el("p", "item-note", formatChileTime(log.timestamp)));
    top.appendChild(left);

    const st = statusInfo(log.status);
    top.appendChild(el("span", `pill ${st.cls}`, st.text));
    card.appendChild(top);

    const meta = el("div", "meta-row");
    const ipSpan = el("span");
    ipSpan.textContent = "IP: ";
    ipSpan.appendChild(el("span", "mono", log.ip || "desconocida"));
    meta.appendChild(ipSpan);

    const loc = log.location || [log.city, log.country].filter(Boolean).join(", ") || "Ubicación desconocida";
    meta.appendChild(el("span", "", `Ubicación: ${loc}`));
    meta.appendChild(el("span", "", `Dispositivo: ${log.device || "Desconocido"}`));
    card.appendChild(meta);

    if (log.ip && log.ip !== "desconocida") {
      const actions = el("div", "item-actions");
      if (log.isBlocked) {
        actions.appendChild(el("span", "pill pill-danger", "IP actualmente bloqueada"));
      } else {
        const btnBlock = el("button", "btn btn-danger btn-sm", `Bloquear IP ${log.ip}`);
        btnBlock.type = "button";
        btnBlock.addEventListener("click", async () => {
          if (!window.confirm(`¿Bloquear la IP ${log.ip}? No podrá ver ningún enlace privado.`)) return;
          try {
            await api("/api/admin/blocks", {
              method: "POST",
              body: JSON.stringify({
                ip: log.ip,
                reason: `Bloqueada desde consulta a ${log.label || log.linkId}`,
              }),
            });
            showToast(`IP ${log.ip} bloqueada`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actions.appendChild(btnBlock);
      }
      card.appendChild(actions);
    }

    els.logsList.appendChild(card);
  }
}

els.btnApplyFilters.addEventListener("click", () => loadLogs());
els.filterLink.addEventListener("change", () => loadLogs());
els.filterStatus.addEventListener("change", () => loadLogs());
els.filterIp.addEventListener("keydown", (e) => {
  if (e.key === "Enter") loadLogs();
});

els.btnClearLogs.addEventListener("click", async () => {
  if (!window.confirm("¿Vaciar todo el historial de consultas?")) return;
  try {
    await api("/api/admin/logs", { method: "DELETE" });
    showToast("Historial limpiado");
    await refreshAll();
  } catch (err) {
    showToast(err.message);
  }
});

/* Render Blocks */
function renderBlocks() {
  els.blocksCount.textContent = String(state.blocks.length);
  els.blocksList.innerHTML = "";
  if (!state.blocks.length) {
    els.blocksList.appendChild(
      el("div", "empty-state", "No hay direcciones IP bloqueadas.")
    );
    return;
  }

  for (const item of state.blocks) {
    const card = el("article", "item-card");
    const top = el("div", "item-top");
    const left = el("div");
    const ipTitle = el("h3", "item-title mono", item.ip);
    left.appendChild(ipTitle);
    if (item.reason) left.appendChild(el("p", "item-note", item.reason));
    top.appendChild(left);
    top.appendChild(el("span", "pill pill-danger", "Bloqueada"));
    card.appendChild(top);

    const meta = el("div", "meta-row");
    meta.appendChild(el("span", "", `Bloqueada el: ${formatChileTime(item.blockedAt)}`));
    card.appendChild(meta);

    const actions = el("div", "item-actions");
    const btnUnblock = el("button", "btn btn-secondary btn-sm", "Desbloquear");
    btnUnblock.type = "button";
    btnUnblock.addEventListener("click", async () => {
      try {
        await api(`/api/admin/blocks?ip=${encodeURIComponent(item.ip)}`, {
          method: "DELETE",
        });
        showToast(`IP ${item.ip} desbloqueada`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });
    actions.appendChild(btnUnblock);
    card.appendChild(actions);
    els.blocksList.appendChild(card);
  }
}

els.formBlockIp.addEventListener("submit", async (e) => {
  e.preventDefault();
  setFieldError(els.blockIpError, "");
  els.btnBlockIp.disabled = true;
  try {
    await api("/api/admin/blocks", {
      method: "POST",
      body: JSON.stringify({
        ip: els.blockIpInput.value.trim(),
        reason: els.blockReasonInput.value.trim(),
      }),
    });
    els.blockIpInput.value = "";
    els.blockReasonInput.value = "";
    showToast("IP bloqueada");
    await refreshAll();
  } catch (err) {
    setFieldError(els.blockIpError, err.message);
  } finally {
    els.btnBlockIp.disabled = false;
  }
});

/* Global events */
els.refresh.addEventListener("click", async () => {
  await refreshAll();
  showToast("Datos actualizados");
});

els.theme.addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || preferredTheme();
  setTheme(current === "dark" ? "light" : "dark");
});

initTheme();
checkAuth();
