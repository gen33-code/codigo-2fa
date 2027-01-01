import {
  buildSessionCookie,
  clearSessionCookie,
  createSessionToken,
  getOrCreateSessionSecret,
  isAuthConfigured,
  isRequestAuthenticated,
  saveInitialPassword,
  verifyAdminCredentials,
} from "../lib/auth.mjs";
import { getClientIp, jsonResponse } from "../lib/client-info.mjs";
import {
  checkLoginRateLimit,
  clearFailedLogin,
  getDataStore,
  recordFailedLogin,
} from "../lib/store.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function handleAdminAuthRequest(req, context, store) {
  if (req.method === "GET") {
    const [configured, authenticated] = await Promise.all([
      isAuthConfigured(store),
      isRequestAuthenticated(req, store),
    ]);
    return jsonResponse({
      configured,
      authenticated,
      setupDisabled: true,
      needsEnvPassword: !configured,
    });
  }

  if (req.method !== "POST") {
    return jsonResponse({ error: "Método no permitido" }, 405);
  }

  let body;
  try {
    body = await req.json();
  } catch {
    return jsonResponse({ error: "Cuerpo JSON inválido" }, 400);
  }

  const action = String(body?.action || "").trim();

  if (action === "logout") {
    return jsonResponse(
      { ok: true },
      200,
      { "set-cookie": clearSessionCookie() }
    );
  }

  if (action === "setup") {
    try {
      const sessionSecret = await saveInitialPassword(store, body?.password);
      const token = createSessionToken(sessionSecret);
      return jsonResponse(
        { ok: true, configured: true, authenticated: true },
        200,
        { "set-cookie": buildSessionCookie(token) }
      );
    } catch (err) {
      return jsonResponse(
        { error: err.message || "No se pudo configurar la contraseña" },
        err.status || 400
      );
    }
  }

  if (action === "login") {
    const configured = await isAuthConfigured(store);
    if (!configured) {
      return jsonResponse(
        {
          error:
            "El panel no está configurado. Define ADMIN_PASSWORD en las variables de entorno de Netlify y vuelve a desplegar.",
        },
        503
      );
    }

    const ip = getClientIp(req, context);
    const rate = await checkLoginRateLimit(store, ip);
    if (!rate.allowed) {
      return jsonResponse(
        { error: "Demasiados intentos fallidos. Espera 15 minutos e intenta de nuevo." },
        429
      );
    }

    const valid = await verifyAdminCredentials(store, body?.password);
    if (!valid) {
      await recordFailedLogin(store, ip);
      await sleep(350);
      return jsonResponse({ error: "Contraseña incorrecta" }, 401);
    }

    await clearFailedLogin(store, ip);
    const sessionSecret = await getOrCreateSessionSecret(store);
    const token = createSessionToken(sessionSecret);
    return jsonResponse(
      { ok: true, authenticated: true },
      200,
      { "set-cookie": buildSessionCookie(token) }
    );
  }

  return jsonResponse({ error: "Acción no válida" }, 400);
}

export default async (req, context) => {
  try {
    return await handleAdminAuthRequest(req, context, getDataStore());
  } catch (err) {
    console.error("[api/admin/auth] error:", err);
    return jsonResponse({ error: "Error interno de autenticación" }, 500);
  }
};

export const config = {
  path: "/api/admin/auth",
};
