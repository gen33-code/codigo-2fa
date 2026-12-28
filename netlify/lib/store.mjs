import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";
import { normalizeIp, isValidIp } from "./client-info.mjs";

const STORE_NAME = "codigo-2fa-data";
const LINK_PREFIX = "link/";
const BLOCK_PREFIX = "block/";
const LOGS_KEY = "logs/recent";
const RATELIMIT_PREFIX = "ratelimit/";
const MAX_LOGS = 600;
const MAX_LOGIN_FAILS = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;

export function getDataStore() {
  return getStore({ name: STORE_NAME, consistency: "strong" });
}

export function isValidLinkId(id) {
  return typeof id === "string" && /^[A-Za-z0-9_-]{6,64}$/.test(id);
}

export function generateLinkId() {
  return crypto.randomBytes(10).toString("base64url");
}

export async function createLink(store, { label, secret, algorithm = "SHA-1", digits = 6, period = 30, note = "" }) {
  const id = generateLinkId();
  const now = new Date().toISOString();
  const record = {
    id,
    label: String(label || "Cuenta 2FA").trim().slice(0, 100) || "Cuenta 2FA",
    secret,
    algorithm,
    digits,
    period,
    note: String(note || "").trim().slice(0, 300),
    active: true,
    createdAt: now,
    queryCount: 0,
    lastQueryAt: null,
    lastIp: null,
  };
  await store.setJSON(`${LINK_PREFIX}${id}`, record);
  return record;
}

export async function getLink(store, id) {
  if (!isValidLinkId(id)) return null;
  const item = await store.get(`${LINK_PREFIX}${id}`, { type: "json" });
  return item && typeof item === "object" ? item : null;
}

export async function saveLink(store, link) {
  await store.setJSON(`${LINK_PREFIX}${link.id}`, link);
  return link;
}

export async function updateLink(store, id, patch) {
  const existing = await getLink(store, id);
  if (!existing) return null;
  const updated = { ...existing };
  if (typeof patch.active === "boolean") updated.active = patch.active;
  if (typeof patch.label === "string") {
    const clean = patch.label.trim().slice(0, 100);
    if (clean) updated.label = clean;
  }
  if (typeof patch.note === "string") {
    updated.note = patch.note.trim().slice(0, 300);
  }
  updated.updatedAt = new Date().toISOString();
  await saveLink(store, updated);
  return updated;
}

export async function deleteLink(store, id) {
  if (!isValidLinkId(id)) return false;
  await store.delete(`${LINK_PREFIX}${id}`);
  return true;
}

export async function listLinks(store) {
  const { blobs } = await store.list({ prefix: LINK_PREFIX });
  const items = await Promise.all(
    blobs.map((b) => store.get(b.key, { type: "json" }).catch(() => null))
  );
  return items
    .filter((x) => x && typeof x === "object" && x.id)
    .sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
}

function blockKey(ip) {
  return `${BLOCK_PREFIX}${encodeURIComponent(normalizeIp(ip))}`;
}

export async function getBlockedIp(store, ip) {
  const clean = normalizeIp(ip);
  if (!clean) return null;
  const item = await store.get(blockKey(clean), { type: "json" });
  return item && typeof item === "object" ? item : null;
}

export async function blockIp(store, ip, reason = "") {
  const clean = normalizeIp(ip);
  if (!isValidIp(clean)) {
    throw Object.assign(new Error("Dirección IP inválida"), { status: 400 });
  }
  const record = {
    ip: clean,
    reason: String(reason || "").trim().slice(0, 200),
    blockedAt: new Date().toISOString(),
  };
  await store.setJSON(blockKey(clean), record);
  return record;
}

export async function unblockIp(store, ip) {
  const clean = normalizeIp(ip);
  if (!clean) return false;
  await store.delete(blockKey(clean));
  return true;
}

export async function listBlockedIps(store) {
  const { blobs } = await store.list({ prefix: BLOCK_PREFIX });
  const items = await Promise.all(
    blobs.map((b) => store.get(b.key, { type: "json" }).catch(() => null))
  );
  return items
    .filter((x) => x && typeof x === "object" && x.ip)
    .sort((a, b) => String(b.blockedAt || "").localeCompare(String(a.blockedAt || "")));
}

export async function getLogs(store) {
  const data = await store.get(LOGS_KEY, { type: "json" });
  return Array.isArray(data) ? data : [];
}

export async function appendLog(store, entry, maxEntries = MAX_LOGS) {
  const logs = await getLogs(store);
  const full = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  };
  logs.unshift(full);
  if (logs.length > maxEntries) {
    logs.length = maxEntries;
  }
  await store.setJSON(LOGS_KEY, logs);
  return full;
}

export async function clearLogs(store) {
  await store.setJSON(LOGS_KEY, []);
}

export async function checkLoginRateLimit(store, ip) {
  const key = `${RATELIMIT_PREFIX}${encodeURIComponent(normalizeIp(ip) || "unknown")}`;
  const data = await store.get(key, { type: "json" });
  const now = Date.now();
  if (!data || !Array.isArray(data.attempts)) return { allowed: true, remaining: MAX_LOGIN_FAILS };
  const recent = data.attempts.filter((ts) => now - ts < LOGIN_WINDOW_MS);
  return {
    allowed: recent.length < MAX_LOGIN_FAILS,
    remaining: Math.max(0, MAX_LOGIN_FAILS - recent.length),
  };
}

export async function recordFailedLogin(store, ip) {
  const key = `${RATELIMIT_PREFIX}${encodeURIComponent(normalizeIp(ip) || "unknown")}`;
  const data = await store.get(key, { type: "json" });
  const now = Date.now();
  const recent = Array.isArray(data?.attempts)
    ? data.attempts.filter((ts) => now - ts < LOGIN_WINDOW_MS)
    : [];
  recent.push(now);
  await store.setJSON(key, { attempts: recent });
}

export async function clearFailedLogin(store, ip) {
  const key = `${RATELIMIT_PREFIX}${encodeURIComponent(normalizeIp(ip) || "unknown")}`;
  await store.delete(key);
}
