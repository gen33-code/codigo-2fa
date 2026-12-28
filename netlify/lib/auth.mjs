import crypto from "node:crypto";

export const SESSION_COOKIE_NAME = "c2fa_admin_session";
export const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const AUTH_CONFIG_KEY = "config/auth";

export function getEnv(name) {
  try {
    if (typeof Netlify !== "undefined" && Netlify?.env?.get) {
      const val = Netlify.env.get(name);
      if (val !== undefined && val !== null) return String(val);
    }
  } catch {
    // Fallback to process.env
  }
  return process.env[name] ? String(process.env[name]) : "";
}

export function timingSafeStringEqual(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(String(password), salt, 64);
  return `scrypt:${salt.toString("hex")}:${derived.toString("hex")}`;
}

export function verifyPassword(password, storedHash) {
  if (typeof storedHash !== "string" || !storedHash.startsWith("scrypt:")) {
    return false;
  }
  const parts = storedHash.split(":");
  if (parts.length !== 3) return false;
  const [, saltHex, hashHex] = parts;
  if (!saltHex || !hashHex) return false;
  try {
    const salt = Buffer.from(saltHex, "hex");
    const expected = Buffer.from(hashHex, "hex");
    const actual = crypto.scryptSync(String(password), salt, expected.length);
    if (actual.length !== expected.length) return false;
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

export function createSessionToken(sessionSecret, ttlSeconds = SESSION_TTL_SECONDS) {
  const now = Date.now();
  const payload = {
    iat: now,
    exp: now + ttlSeconds * 1000,
    jti: crypto.randomBytes(12).toString("base64url"),
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", String(sessionSecret))
    .update(encoded)
    .digest("base64url");
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token, sessionSecret) {
  if (typeof token !== "string" || !sessionSecret) return false;
  const dot = token.indexOf(".");
  if (dot <= 0 || dot === token.length - 1) return false;
  const encoded = token.slice(0, dot);
  const providedSig = token.slice(dot + 1);
  const expectedSig = crypto
    .createHmac("sha256", String(sessionSecret))
    .update(encoded)
    .digest("base64url");

  if (!timingSafeStringEqual(providedSig, expectedSig)) {
    return false;
  }
  try {
    const payload = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
    return typeof payload?.exp === "number" && payload.exp > Date.now();
  } catch {
    return false;
  }
}

export function parseCookies(cookieHeader) {
  const out = Object.create(null);
  if (!cookieHeader) return out;
  for (const part of String(cookieHeader).split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key) {
      try {
        out[key] = decodeURIComponent(val);
      } catch {
        out[key] = val;
      }
    }
  }
  return out;
}

export function buildSessionCookie(token, maxAgeSeconds = SESSION_TTL_SECONDS) {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

export function clearSessionCookie() {
  return `${SESSION_COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

export async function getAuthConfig(store) {
  const stored = await store.get(AUTH_CONFIG_KEY, { type: "json" });
  return stored && typeof stored === "object" ? stored : null;
}

export async function isAuthConfigured(store) {
  if (getEnv("ADMIN_PASSWORD")) return true;
  const cfg = await getAuthConfig(store);
  return Boolean(cfg?.passwordHash);
}

export async function getOrCreateSessionSecret(store) {
  const envSecret = getEnv("SESSION_SECRET");
  if (envSecret) return envSecret;

  const existing = (await getAuthConfig(store)) || {};
  if (existing.sessionSecret) return existing.sessionSecret;

  const generated = crypto.randomBytes(32).toString("hex");
  await store.setJSON(AUTH_CONFIG_KEY, {
    ...existing,
    sessionSecret: generated,
    updatedAt: new Date().toISOString(),
  });
  return generated;
}

export async function saveInitialPassword(store, password) {
  const already = await isAuthConfigured(store);
  if (already) {
    throw Object.assign(new Error("El panel ya tiene una contraseña configurada."), {
      status: 409,
    });
  }
  if (typeof password !== "string" || password.length < 6 || password.length > 128) {
    throw Object.assign(new Error("La contraseña debe tener entre 6 y 128 caracteres."), {
      status: 400,
    });
  }
  const existing = (await getAuthConfig(store)) || {};
  const sessionSecret = getEnv("SESSION_SECRET") || existing.sessionSecret || crypto.randomBytes(32).toString("hex");
  const passwordHash = hashPassword(password);
  await store.setJSON(AUTH_CONFIG_KEY, {
    passwordHash,
    sessionSecret,
    createdAt: new Date().toISOString(),
  });
  return sessionSecret;
}

export async function verifyAdminCredentials(store, password) {
  if (typeof password !== "string" || !password) return false;
  const cfg = await getAuthConfig(store);
  if (cfg?.passwordHash && verifyPassword(password, cfg.passwordHash)) {
    return true;
  }
  const envPassword = getEnv("ADMIN_PASSWORD");
  if (envPassword && timingSafeStringEqual(password, envPassword)) {
    return true;
  }
  return false;
}

export async function isRequestAuthenticated(req, store) {
  const cookies = parseCookies(req.headers.get("cookie") || "");
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) return false;

  const envSecret = getEnv("SESSION_SECRET");
  if (envSecret && verifySessionToken(token, envSecret)) {
    return true;
  }
  const cfg = await getAuthConfig(store);
  if (cfg?.sessionSecret && verifySessionToken(token, cfg.sessionSecret)) {
    return true;
  }
  return false;
}
