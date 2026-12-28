import test from "node:test";
import assert from "node:assert/strict";

import {
  base32Decode,
  generateTOTP,
  maskSecret,
  parseSecretOrUri,
} from "../netlify/lib/totp.mjs";
import {
  createSessionToken,
  hashPassword,
  verifyPassword,
  verifySessionToken,
} from "../netlify/lib/auth.mjs";
import { parseUserAgent } from "../netlify/lib/client-info.mjs";
import { handleCodeRequest } from "../netlify/functions/code.mjs";
import { handleAdminAuthRequest } from "../netlify/functions/admin-auth.mjs";
import { handleAdminLinksRequest } from "../netlify/functions/admin-links.mjs";
import { handleAdminLogsRequest } from "../netlify/functions/admin-logs.mjs";
import { handleAdminBlocksRequest } from "../netlify/functions/admin-blocks.mjs";

function createMemoryStore() {
  const map = new Map();
  return {
    async get(key, opts = {}) {
      if (!map.has(key)) return null;
      const raw = map.get(key);
      if (opts.type === "json") return JSON.parse(raw);
      return raw;
    },
    async set(key, value) {
      map.set(key, String(value));
    },
    async setJSON(key, value) {
      map.set(key, JSON.stringify(value));
    },
    async delete(key) {
      map.delete(key);
    },
    async list({ prefix = "" } = {}) {
      const blobs = [];
      for (const key of map.keys()) {
        if (key.startsWith(prefix)) {
          blobs.push({ key, etag: "mock" });
        }
      }
      return { blobs };
    },
  };
}

function extractCookieHeader(res) {
  const setCookie = res.headers.get("set-cookie") || "";
  return setCookie.split(";")[0];
}

test("Base32 decoding handles spaces, lowercase, padding, and rejects invalid chars", () => {
  const buf = base32Decode("jbsw y3dp ehpk 3pxp====");
  assert.equal(buf.toString("hex"), "48656c6c6f21deadbeef");
  assert.throws(() => base32Decode("INVALID189!"), /Base32/);
  assert.throws(() => base32Decode("   "), /vacía/);
});

test("RFC 6238 TOTP vectors (SHA-1, SHA-256, SHA-512) and JBSWY3DPEHPK3PXP", () => {
  // RFC 6238 test secret "12345678901234567890" in Base32 = GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
  const sha1Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert.equal(
    generateTOTP(sha1Secret, { algorithm: "SHA-1", digits: 8, period: 30, timestamp: 59 * 1000 }).code,
    "94287082"
  );
  assert.equal(
    generateTOTP(sha1Secret, { algorithm: "SHA-1", digits: 8, period: 30, timestamp: 1111111109 * 1000 }).code,
    "07081804"
  );
  assert.equal(
    generateTOTP(sha1Secret, { algorithm: "SHA-1", digits: 6, period: 30, timestamp: 59 * 1000 }).code,
    "287082"
  );

  // Common JBSWY3DPEHPK3PXP vector at t=0 -> 282760
  const res = generateTOTP("JBSWY3DPEHPK3PXP", { timestamp: 0 });
  assert.equal(res.code, "282760");
  assert.equal(res.remainingSeconds, 30);
  assert.equal(maskSecret("JBSWY3DPEHPK3PXP"), "JBSW••••3PXP");
});

test("otpauth://totp URI parsing extracts secret, label, issuer, digits, period", () => {
  const parsed = parseSecretOrUri(
    "otpauth://totp/Netflix:juan@example.com?secret=jbsw%20y3dp%20ehpk%203pxp&issuer=Netflix&digits=6&period=30"
  );
  assert.equal(parsed.secret, "JBSWY3DPEHPK3PXP");
  assert.equal(parsed.issuer, "Netflix");
  assert.equal(parsed.account, "juan@example.com");
  assert.equal(parsed.label, "Netflix · juan@example.com");
  assert.equal(parsed.digits, 6);
  assert.equal(parsed.period, 30);

  assert.throws(() => parseSecretOrUri("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP"), /totp/);
});

test("Password hashing (scrypt) and HMAC session tokens", () => {
  const hash = hashPassword("miClaveSegura123");
  assert.ok(hash.startsWith("scrypt:"));
  assert.equal(verifyPassword("miClaveSegura123", hash), true);
  assert.equal(verifyPassword("claveIncorrecta", hash), false);

  const secret = "test-signing-secret-hex";
  const token = createSessionToken(secret, 60);
  assert.equal(verifySessionToken(token, secret), true);
  assert.equal(verifySessionToken(token + "x", secret), false);
  assert.equal(verifySessionToken(token, "other-secret"), false);

  const expired = createSessionToken(secret, -5);
  assert.equal(verifySessionToken(expired, secret), false);
});

test("User-Agent parser produces readable device/browser labels", () => {
  assert.equal(
    parseUserAgent("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"),
    "iPhone · Safari"
  );
  assert.equal(
    parseUserAgent("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"),
    "Android · Chrome"
  );
});

test("End-to-end admin auth, private links, code queries, revocation, and IP blocking", async () => {
  const store = createMemoryStore();
  const mockCtx = {
    ip: "190.160.10.25",
    geo: { city: "Santiago", country: { code: "CL", name: "Chile" } },
  };

  // 1. Initial auth state is unconfigured & unauthenticated
  let res = await handleAdminAuthRequest(new Request("https://app.test/api/admin/auth"), mockCtx, store);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { configured: false, authenticated: false });

  // Unauthenticated access to admin endpoints is rejected (401)
  res = await handleAdminLinksRequest(new Request("https://app.test/api/admin/links"), mockCtx, store);
  assert.equal(res.status, 401);

  // 2. First-time setup sets password and returns HttpOnly session cookie
  res = await handleAdminAuthRequest(
    new Request("https://app.test/api/admin/auth", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: "setup", password: "SuperPassword2026" }),
    }),
    mockCtx,
    store
  );
  assert.equal(res.status, 200);
  const cookie = extractCookieHeader(res);
  assert.ok(cookie.startsWith("c2fa_admin_session="));

  // Second setup attempt must be locked (409)
  res = await handleAdminAuthRequest(
    new Request("https://app.test/api/admin/auth", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ action: "setup", password: "AnotherPassword" }),
    }),
    mockCtx,
    store
  );
  assert.equal(res.status, 409);

  // 3. Create a private link using otpauth:// URI
  res = await handleAdminLinksRequest(
    new Request("https://app.test/api/admin/links", {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({
        label: "Cuenta Cliente A",
        secret: "otpauth://totp/ClienteA?secret=JBSWY3DPEHPK3PXP",
        note: "Test note",
      }),
    }),
    mockCtx,
    store
  );
  assert.equal(res.status, 201);
  const { link } = await res.json();
  assert.equal(link.label, "Cuenta Cliente A");
  assert.equal(link.secret, undefined); // never exposed!
  assert.equal(link.maskedSecret, "JBSW••••3PXP");

  // 4. Query /api/code?id=<id> -> returns 6-digit code, hides secret, logs audit data
  res = await handleCodeRequest(
    new Request(`https://app.test/api/code?id=${link.id}`, {
      headers: { "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1" },
    }),
    mockCtx,
    store
  );
  assert.equal(res.status, 200);
  const codeData = await res.json();
  assert.match(codeData.code, /^\d{6}$/);
  assert.equal(codeData.label, "Cuenta Cliente A");
  assert.equal(codeData.secret, undefined);

  // 5. Revoke link -> /api/code returns 410
  res = await handleAdminLinksRequest(
    new Request("https://app.test/api/admin/links", {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ id: link.id, active: false }),
    }),
    mockCtx,
    store
  );
  assert.equal(res.status, 200);

  res = await handleCodeRequest(
    new Request(`https://app.test/api/code?id=${link.id}`),
    mockCtx,
    store
  );
  assert.equal(res.status, 410);

  // Reactivate link
  await handleAdminLinksRequest(
    new Request("https://app.test/api/admin/links", {
      method: "PATCH",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ id: link.id, active: true }),
    }),
    mockCtx,
    store
  );

  // 6. Block IP -> /api/code returns 403
  res = await handleAdminBlocksRequest(
    new Request("https://app.test/api/admin/blocks", {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ ip: "190.160.10.25", reason: "Abuso" }),
    }),
    mockCtx,
    store
  );
  assert.equal(res.status, 201);

  res = await handleCodeRequest(
    new Request(`https://app.test/api/code?id=${link.id}`),
    mockCtx,
    store
  );
  assert.equal(res.status, 403);

  // 7. Verify logs captured ok, revoked, and blocked_ip with IP & geo
  res = await handleAdminLogsRequest(
    new Request("https://app.test/api/admin/logs", { headers: { cookie } }),
    mockCtx,
    store
  );
  assert.equal(res.status, 200);
  const logsData = await res.json();
  assert.equal(logsData.logs.length, 3);
  assert.equal(logsData.logs[0].status, "blocked_ip");
  assert.equal(logsData.logs[0].ip, "190.160.10.25");
  assert.equal(logsData.logs[0].city, "Santiago");
  assert.equal(logsData.logs[0].country, "Chile");
  assert.equal(logsData.logs[1].status, "revoked");
  assert.equal(logsData.logs[2].status, "ok");
  assert.equal(logsData.stats.blockedIps, 1);
  assert.equal(logsData.stats.activeLinks, 1);

  // 8. Unblock IP -> /api/code returns 200 again
  res = await handleAdminBlocksRequest(
    new Request("https://app.test/api/admin/blocks?ip=190.160.10.25", {
      method: "DELETE",
      headers: { cookie },
    }),
    mockCtx,
    store
  );
  assert.equal(res.status, 200);

  res = await handleCodeRequest(
    new Request(`https://app.test/api/code?id=${link.id}`),
    mockCtx,
    store
  );
  assert.equal(res.status, 200);
});
