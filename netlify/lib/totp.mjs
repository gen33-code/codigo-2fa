import crypto from "node:crypto";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_LOOKUP = Object.create(null);
for (let i = 0; i < BASE32_ALPHABET.length; i++) {
  BASE32_LOOKUP[BASE32_ALPHABET[i]] = i;
}

const ALGO_MAP = {
  "SHA-1": "sha1",
  SHA1: "sha1",
  "SHA-256": "sha256",
  SHA256: "sha256",
  "SHA-512": "sha512",
  SHA512: "sha512",
};

const CANONICAL_ALGO = {
  sha1: "SHA-1",
  sha256: "SHA-256",
  sha512: "SHA-512",
};

export function parseStrictInt(raw, fallback) {
  if (raw == null || raw === "") return fallback;
  const text = String(raw).trim();
  if (!/^[0-9]+$/.test(text)) return NaN;
  return Number(text);
}

export function normalizeSecret(raw) {
  return String(raw || "")
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, "")
    .replace(/=+$/g, "");
}

export function base32Decode(raw) {
  const clean = normalizeSecret(raw);
  if (!clean) {
    throw Object.assign(new Error("Clave vacía"), { code: "empty" });
  }
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    const idx = BASE32_LOOKUP[ch];
    if (idx === undefined) {
      throw Object.assign(new Error("Clave Base32 inválida"), { code: "invalid-base32" });
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bytes.length === 0) {
    throw Object.assign(new Error("Clave Base32 inválida"), { code: "invalid-base32" });
  }
  return Buffer.from(bytes);
}

export function normalizeAlgorithm(raw) {
  const key = String(raw || "SHA-1").trim().toUpperCase();
  const nodeAlgo = ALGO_MAP[key];
  if (!nodeAlgo) {
    throw Object.assign(new Error("Algoritmo no soportado"), { code: "unsupported-algorithm" });
  }
  return CANONICAL_ALGO[nodeAlgo];
}

export function parseSecretOrUri(rawInput) {
  const text = String(rawInput || "").trim();
  if (!text) {
    throw Object.assign(new Error("Ingresa una clave secreta o enlace otpauth://"), { code: "empty" });
  }

  if (/^otpauth:\/\//i.test(text)) {
    let url;
    try {
      url = new URL(text);
    } catch {
      throw Object.assign(new Error("Enlace otpauth:// inválido"), { code: "invalid-uri" });
    }
    const type = url.hostname.toLowerCase();
    if (type !== "totp") {
      throw Object.assign(new Error("Solo se admiten enlaces otpauth://totp/"), { code: "not-totp" });
    }
    const secretRaw = url.searchParams.get("secret");
    if (!secretRaw) {
      throw Object.assign(new Error("El enlace otpauth:// no contiene secret"), { code: "missing-secret" });
    }
    const secret = normalizeSecret(secretRaw);
    base32Decode(secret);

    const algorithm = normalizeAlgorithm(url.searchParams.get("algorithm") || "SHA-1");
    const digits = parseStrictInt(url.searchParams.get("digits"), 6);
    if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
      throw Object.assign(new Error("Dígitos inválidos (6 a 8)"), { code: "invalid-digits" });
    }
    const period = parseStrictInt(url.searchParams.get("period"), 30);
    if (!Number.isInteger(period) || period < 1 || period > 3600) {
      throw Object.assign(new Error("Periodo inválido"), { code: "invalid-period" });
    }

    const rawPath = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
    let issuer = (url.searchParams.get("issuer") || "").trim();
    let account = rawPath.trim();
    if (rawPath.includes(":")) {
      const idx = rawPath.indexOf(":");
      const pathIssuer = rawPath.slice(0, idx).trim();
      const pathAccount = rawPath.slice(idx + 1).trim();
      if (!issuer) issuer = pathIssuer;
      account = pathAccount || pathIssuer;
    }
    const label = issuer && account && issuer !== account ? `${issuer} · ${account}` : account || issuer;

    return { secret, algorithm, digits, period, label, issuer, account };
  }

  const secret = normalizeSecret(text);
  base32Decode(secret);
  return {
    secret,
    algorithm: "SHA-1",
    digits: 6,
    period: 30,
    label: "",
    issuer: "",
    account: "",
  };
}

export function generateTOTP(
  secret,
  { algorithm = "SHA-1", digits = 6, period = 30, timestamp = Date.now() } = {}
) {
  const key = base32Decode(secret);
  const canonicalAlgo = normalizeAlgorithm(algorithm);
  const nodeAlgo = ALGO_MAP[canonicalAlgo];
  const d = Number(digits) || 6;
  const p = Number(period) || 30;
  if (!Number.isInteger(d) || d < 6 || d > 8) {
    throw Object.assign(new Error("Dígitos inválidos"), { code: "invalid-digits" });
  }
  if (!Number.isInteger(p) || p < 1 || p > 3600) {
    throw Object.assign(new Error("Periodo inválido"), { code: "invalid-period" });
  }

  const epochSec = Math.floor(timestamp / 1000);
  const counter = Math.floor(epochSec / p);
  const remainingSeconds = p - (epochSec % p);

  const counterBuf = Buffer.alloc(8);
  const hi = Math.floor(counter / 0x100000000);
  const lo = counter >>> 0;
  counterBuf.writeUInt32BE(hi, 0);
  counterBuf.writeUInt32BE(lo, 4);

  const hmac = crypto.createHmac(nodeAlgo, key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  const mod = 10 ** d;
  const code = String(binary % mod).padStart(d, "0");

  return {
    code,
    remainingSeconds,
    period: p,
    digits: d,
    counter,
  };
}

export function maskSecret(secret) {
  const clean = normalizeSecret(secret);
  if (clean.length <= 8) return "••••••••";
  return `${clean.slice(0, 4)}••••${clean.slice(-4)}`;
}
