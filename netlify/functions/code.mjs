import { generateTOTP } from "../lib/totp.mjs";
import {
  getClientGeo,
  getClientIp,
  jsonResponse,
  parseUserAgent,
} from "../lib/client-info.mjs";
import {
  appendLog,
  checkCodeRateLimit,
  getBlockedIp,
  getDataStore,
  getLink,
  isLinkExpired,
  isValidLinkId,
  recordLinkQuery,
  shouldLogNotFound,
} from "../lib/store.mjs";

export async function handleCodeRequest(req, context, store) {
  if (req.method !== "GET") {
    return jsonResponse({ error: "Método no permitido" }, 405);
  }

  const url = new URL(req.url);
  const id = (url.searchParams.get("id") || "").trim();
  const ip = getClientIp(req, context);
  const geo = getClientGeo(context);
  const userAgent = req.headers.get("user-agent") || "";
  const device = parseUserAgent(userAgent);

  const rate = await checkCodeRateLimit(store, ip);
  if (!rate.allowed) {
    return jsonResponse(
      { error: "Demasiadas consultas. Espera un momento e inténtalo de nuevo." },
      429,
      { "retry-after": String(Math.ceil((rate.retryAfterMs || 1000) / 1000)) }
    );
  }

  const baseLog = {
    linkId: id || "-",
    ip,
    country: geo.country,
    countryCode: geo.countryCode,
    city: geo.city,
    location: geo.locationLabel,
    device,
    userAgent: userAgent.slice(0, 240),
  };

  if (!isValidLinkId(id)) {
    return jsonResponse({ error: "Enlace no válido" }, 404);
  }

  let blocked;
  let link;
  try {
    [blocked, link] = await Promise.all([
      getBlockedIp(store, ip),
      getLink(store, id),
    ]);
  } catch (err) {
    if (err.code === "decrypt-failed" || err.code === "missing-secrets-key") {
      return jsonResponse({ error: "No se pudo leer este enlace en el servidor." }, 503);
    }
    throw err;
  }

  if (blocked) {
    await appendLog(store, {
      ...baseLog,
      label: link?.label || "Enlace desconocido",
      status: "blocked_ip",
    });
    return jsonResponse({ error: "Acceso restringido" }, 403);
  }

  if (!link) {
    if (await shouldLogNotFound(store, ip)) {
      await appendLog(store, {
        ...baseLog,
        label: "Enlace inexistente",
        status: "not_found",
      });
    }
    return jsonResponse({ error: "Este enlace no existe o fue eliminado" }, 404);
  }

  if (link.active === false) {
    await appendLog(store, {
      ...baseLog,
      label: link.label,
      status: "revoked",
    });
    return jsonResponse(
      { error: "Este enlace fue desactivado por el administrador" },
      410
    );
  }

  if (isLinkExpired(link)) {
    await appendLog(store, {
      ...baseLog,
      label: link.label,
      status: "expired",
    });
    return jsonResponse(
      { error: "Este enlace privado expiró. Pide uno nuevo al administrador." },
      410
    );
  }

  const now = Date.now();
  let totp;
  try {
    totp = generateTOTP(link.secret, {
      algorithm: link.algorithm || "SHA-1",
      digits: link.digits || 6,
      period: link.period || 30,
      timestamp: now,
    });
  } catch (err) {
    if (err.code === "decrypt-failed" || err.code === "missing-secrets-key") {
      return jsonResponse({ error: "No se pudo leer este enlace en el servidor." }, 503);
    }
    throw err;
  }

  const nowIso = new Date(now).toISOString();

  // Nunca reescribe el registro del enlace: evita resucitar uno recién revocado
  // y no pisa conteos concurrentes en el mismo blob.
  await Promise.all([
    recordLinkQuery(store, link.id, ip),
    appendLog(store, {
      ...baseLog,
      label: link.label,
      status: "ok",
    }),
  ]);

  return jsonResponse({
    label: link.label,
    code: totp.code,
    remainingSeconds: totp.remainingSeconds,
    period: totp.period,
    digits: totp.digits,
    expiresAt: link.expiresAt || null,
    serverTime: nowIso,
    privacyNotice:
      "Al consultar este enlace se registran la IP, la ubicación aproximada y el dispositivo.",
  });
}

export default async (req, context) => {
  try {
    return await handleCodeRequest(req, context, getDataStore());
  } catch (err) {
    console.error("[api/code] error:", err);
    if (err.code === "missing-secrets-key" || err.status === 503) {
      return jsonResponse({ error: err.message || "Servidor mal configurado" }, 503);
    }
    return jsonResponse({ error: "Error interno al generar el código" }, 500);
  }
};

export const config = {
  path: "/api/code",
};
