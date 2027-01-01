process.env.SECRETS_KEY = "b".repeat(64);

import test from "node:test";
import assert from "node:assert/strict";
import { decryptSecret, encryptSecret, isEncryptedSecret } from "../netlify/lib/crypto.mjs";

test("AES-GCM roundtrip hides the plaintext secret", () => {
  const sealed = encryptSecret("JBSWY3DPEHPK3PXP");
  assert.equal(isEncryptedSecret(sealed), true);
  assert.equal(sealed.includes("JBSWY3DPEHPK3PXP"), false);
  assert.equal(decryptSecret(sealed), "JBSWY3DPEHPK3PXP");
});

test("decryptSecret rejects tampered payloads", () => {
  const sealed = encryptSecret("JBSWY3DPEHPK3PXP");
  assert.throws(() => decryptSecret(sealed.slice(0, -2) + "aa"), /descifrar|leer/);
});
