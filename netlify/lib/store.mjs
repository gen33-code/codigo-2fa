import crypto from "node:crypto";
import { getStore } from "@netlify/blobs";
import { normalizeIp, isValidIp } from "./client-info.mjs";
import { openLinkRecord, sealLinkRecord } from "./crypto.mjs";

const STORE_NAME = "codigo-2fa-data";
const LINK_PREFIX = "link/";
const STATS_PREFIX = "stats/";
const BLOCK_PREFIX = "block/";
const LOG_PREFIX = "log/";
const LOGS_KEY = "logs/recent";
const RATELIMIT_PREFIX = "ratelimit/";
const CODE_RL_PREFIX = "coderl/";
const MAX_LOGS = 600;
const MAX_LOGIN_FAILS = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const CODE_WINDOW_MS = 60 * 1000;
const MAX_CODE_LOOKUPS = 30;
const MAX_NOT_FOUND_LOGS = 5;
const DEFAULT_TTL_DAYS = 7;
const MAX_TTL_DAYS = 90;

export function getDataStore() {
  return getStore({ name: STORE_NAME, consistency: "strong" });
}

export function isValidLinkId(id) {
  return typeof id === "string" && /^[A-Za-z0-9_-]{6,64}$/.test(id);
}

export function generateLinkId() {
  return crypto.randomBytes(10).toString("base64url");
}

export function clampTtlDays(raw) {
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1) return DEFAULT_TTL_DAYS;
  return Math.min(MAX_TTL_DAYS, n);
}

export function defaultTtlDays() {
  return DEFAULT_TTL_DAYS;
}

function statsKey(id) {
  return `${STATS_PREFIX}${id}`;
}

async function readStats(store, id) {
  const item = await store.get(statsKey(id), { type: "json" });
  return item && typeof item === "object" ? item : { queryCount: 0, lastQueryAt: null, lastIp: null };
}

export async function recordLinkQuery(store, id, ip) {
  const prev = await readStats(store, id);
  const next = {
    queryCount: (Number(prev.queryCount) || 0) + 1,
    lastQueryAt: new Date().toISOString(),
    lastIp: ip || null,
  };
  await store.setJSON(statsKey(id), next);
  return next;
}

export async function getLinkStats(store, id) {
  return readStats(store, id);
}

async function migratePlaintextSecret(store, raw) {
  if (!raw || typeof raw !== "object" || !raw.secret) return raw;
  if (String(raw.secret).startsWith("enc:v1:")) return raw;
  try {
    const sealed = sealLinkRecord(raw);
    await store.setJSON(`${LINK_PREFIX}${raw.id}`, sealed);
    return sealed;
  } catch {
    return raw;
  }
}

export async function createLink(
  store,
  {
    label,
    secret,
    algorithm = "SHA-1",
    digits = 6,
    period = 30,
    note = "",
    ttlDays = DEFAULT_TTL_DAYS,
  }
) {
  const id = generateLinkId();
  const now = Date.now();
  const days = clampTtlDays(ttlDays);
  const record = {
    id,
    label: String(label || "Cuenta 2FA").trim().slice(0, 100) || "Cuenta 2FA",
    secret,
    algorithm,
    digits,
    period,
    note: String(note || "").trim().slice(0, 300),
    active: true,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + days * 24 * 60 * 60 * 1000).toISOString(),
    ttlDays: days,
    queryCount: 0,
    lastQueryAt: null,
    lastIp: null,
  };
  await store.setJSON(`${LINK_PREFIX}${id}`, sealLinkRecord(record));
  await store.setJSON(statsKey(id), { queryCount: 0, lastQueryAt: null, lastIp: null });
  return record;
}

export async function getLink(store, id) {
  if (!isValidLinkId(id)) return null;
  let item = await store.get(`${LINK_PREFIX}${id}`, { type: "json" });
  if (!item || typeof item !== "object") return null;
  item = await migratePlaintextSecret(store, item);
  const opened = openLinkRecord(item);
  const stats = await readStats(store, id);
  return {
    ...opened,
    queryCount: Number(stats.queryCount) || Number(opened.queryCount) || 0,
    lastQueryAt: stats.lastQueryAt || opened.lastQueryAt || null,
    lastIp: stats.lastIp || opened.lastIp || null,
  };
}

export async function saveLink(store, link) {
  const toStore = { ...link };
  delete toStore.queryCount;
  delete toStore.lastQueryAt;
  delete toStore.lastIp;
  await store.setJSON(`${LINK_PREFIX}${link.id}`, sealLinkRecord(toStore));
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
  if (patch.ttlDays != null) {
    const days = clampTtlDays(patch.ttlDays);
    updated.ttlDays = days;
    updated.expiresAt = new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
  }
  updated.updatedAt = new Date().toISOString();
  await saveLink(store, updated);
  return getLink(store, id);
}

export async function deleteLink(store, id) {
  if (!isValidLinkId(id)) return false;
  await store.delete(`${LINK_PREFIX}${id}`);
  await store.delete(statsKey(id));
  return true;
}

export function isLinkExpired(link, now = Date.now()) {
  if (!link?.expiresAt) return false;
  const ts = Date.parse(link.expiresAt);
  return Number.isFinite(ts) && ts <= now;
}

export async function listLinks(store) {
  const { blobs } = await store.list({ prefix: LINK_PREFIX });
  const items = await Promise.all(
    blobs.map(async (b) => {
      const raw = await store.get(b.key, { type: "json" }).catch(() => null);
      if (!raw || typeof raw !== "object" || !raw.id) return null;
      const migrated = await migratePlaintextSecret(store, raw);
      try {
        const opened = openLinkRecord(migrated);
        const stats = await readStats(store, opened.id);
        return {
          ...opened,
          queryCount: Number(stats.queryCount) || Number(opened.queryCount) || 0,
          lastQueryAt: stats.lastQueryAt || opened.lastQueryAt || null,
          lastIp: stats.lastIp || opened.lastIp || null,
        };
      } catch {
        return {
          ...migrated,
          secret: "",
          decryptError: true,
          queryCount: 0,
        };
      }
    })
  );
  return items
    .filter(Boolean)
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

async function listLogEntries(store) {
  const { blobs } = await store.list({ prefix: LOG_PREFIX });
  const items = await Promise.all(
    blobs.map(async (b) => {
      const entry = await store.get(b.key, { type: "json" }).catch(() => null);
      return entry && typeof entry === "object" ? { key: b.key, entry } : null;
    })
  );
  const fromPrefix = items.filter(Boolean);
  if (fromPrefix.length) {
    return fromPrefix.sort((a, b) =>
      String(b.entry.timestamp || "").localeCompare(String(a.entry.timestamp || ""))
    );
  }
  const legacy = await store.get(LOGS_KEY, { type: "json" });
  if (!Array.isArray(legacy)) return [];
  return legacy.map((entry, i) => ({ key: `${LOGS_KEY}:${i}`, entry }));
}

export async function getLogs(store) {
  const rows = await listLogEntries(store);
  return rows.map((r) => r.entry);
}

async function trimLogs(store, maxEntries = MAX_LOGS) {
  const rows = await listLogEntries(store);
  if (rows.length <= maxEntries) return;
  const extra = rows.slice(maxEntries);
  await Promise.all(
    extra.map((row) => (row.key.startsWith(LOG_PREFIX) ? store.delete(row.key) : Promise.resolve()))
  );
}

export async function appendLog(store, entry, maxEntries = MAX_LOGS) {
  const full = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
  };
  const key = `${LOG_PREFIX}${full.timestamp}-${full.id}`;
  await store.setJSON(key, full);
  await trimLogs(store, maxEntries);
  return full;
}

export async function clearLogs(store) {
  const { blobs } = await store.list({ prefix: LOG_PREFIX });
  await Promise.all(blobs.map((b) => store.delete(b.key)));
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

async function bumpWindow(store, key, windowMs, max) {
  const now = Date.now();
  const data = await store.get(key, { type: "json" });
  const recent = Array.isArray(data?.hits) ? data.hits.filter((ts) => now - ts < windowMs) : [];
  if (recent.length >= max) {
    return { allowed: false, remaining: 0, retryAfterMs: windowMs - (now - recent[0]) };
  }
  recent.push(now);
  await store.setJSON(key, { hits: recent });
  return { allowed: true, remaining: Math.max(0, max - recent.length), retryAfterMs: 0 };
}

export async function checkCodeRateLimit(store, ip) {
  const key = `${CODE_RL_PREFIX}${encodeURIComponent(normalizeIp(ip) || "unknown")}`;
  return bumpWindow(store, key, CODE_WINDOW_MS, MAX_CODE_LOOKUPS);
}

export async function shouldLogNotFound(store, ip) {
  const key = `${CODE_RL_PREFIX}nf:${encodeURIComponent(normalizeIp(ip) || "unknown")}`;
  const result = await bumpWindow(store, key, CODE_WINDOW_MS, MAX_NOT_FOUND_LOGS);
  return result.allowed;
}
