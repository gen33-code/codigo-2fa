import crypto from "node:crypto";

function getEnv(name) {
  try {
    if (typeof Netlify !== "undefined" && Netlify?.env?.get) {
      const val = Netlify.env.get(name);
      if (val !== undefined && val !== null) return String(val);
    }
  } catch {
    /* fallback */
  }
  return process.env[name] ? String(process.env[name]) : "";
}

const PREFIX = "enc:v1:";

export function getSecretsKey() {
  const raw = getEnv("SECRETS_KEY").trim();
  if (!raw) return null;
  if (/^[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw, "hex");
  }
  try {
    const buf = Buffer.from(raw, "base64");
    if (buf.length === 32) return buf;
  } catch {
    /* ignore */
  }
  return crypto.createHash("sha256").update(raw, "utf8").digest();
}

export function requireSecretsKey() {
  const key = getSecretsKey();
  if (!key) {
    throw Object.assign(
      new Error("Falta SECRETS_KEY en el servidor. Configúrala en las variables de entorno de Netlify."),
      { status: 503, code: "missing-secrets-key" }
    );
  }
  return key;
}

export function isEncryptedSecret(value) {
  return typeof value === "string" && value.startsWith(PREFIX);
}

export function encryptSecret(plain) {
  const key = requireSecretsKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(plain), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${PREFIX}${iv.toString("base64url")}:${tag.toString("base64url")}:${ciphertext.toString("base64url")}`;
}

export function decryptSecret(payload) {
  if (!isEncryptedSecret(payload)) {
    return String(payload || "");
  }
  const key = requireSecretsKey();
  const parts = payload.slice(PREFIX.length).split(":");
  if (parts.length !== 3) {
    throw Object.assign(new Error("No se pudo leer la clave cifrada"), { code: "decrypt-failed" });
  }
  const [ivB64, tagB64, dataB64] = parts;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(ivB64, "base64url"));
    decipher.setAuthTag(Buffer.from(tagB64, "base64url"));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(dataB64, "base64url")),
      decipher.final(),
    ]);
    return plain.toString("utf8");
  } catch {
    throw Object.assign(new Error("No se pudo descifrar la clave del enlace"), { code: "decrypt-failed" });
  }
}

export function sealLinkRecord(record) {
  const sealed = { ...record };
  if (sealed.secret && !isEncryptedSecret(sealed.secret)) {
    sealed.secret = encryptSecret(sealed.secret);
  }
  return sealed;
}

export function openLinkRecord(record) {
  if (!record || typeof record !== "object") return record;
  const opened = { ...record };
  if (opened.secret) {
    opened.secret = decryptSecret(opened.secret);
  }
  return opened;
}
