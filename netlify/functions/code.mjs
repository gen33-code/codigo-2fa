import { generateTOTP } from "../lib/totp.mjs";
import {
  getClientGeo,
  getClientIp,
  jsonResponse,
  parseUserAgent,
} from "../lib/client-info.mjs";
import {
  appendLog,
  getBlockedIp,
  getDataStore,
  getLink,
  isValidLinkId,
  saveLink,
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

  const [blocked, link] = await Promise.all([
    getBlockedIp(store, ip),
    getLink(store, id),
  ]);

  if (blocked) {
    await appendLog(store, {
      ...baseLog,
      label: link?.label || "Enlace desconocido",
      status: "blocked_ip",
    });
    return jsonResponse({ error: "Acceso restringido" }, 403);
  }

  if (!link) {
    await appendLog(store, {
      ...baseLog,
      label: "Enlace inexistente",
      status: "not_found",
    });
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

  const now = Date.now();
  const totp = generateTOTP(link.secret, {
    algorithm: link.algorithm || "SHA-1",
    digits: link.digits || 6,
    period: link.period || 30,
    timestamp: now,
  });

  const nowIso = new Date(now).toISOString();
  const updatedLink = {
    ...link,
    queryCount: (Number(link.queryCount) || 0) + 1,
    lastQueryAt: nowIso,
    lastIp: ip,
  };

  await Promise.all([
    saveLink(store, updatedLink),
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
    serverTime: nowIso,
  });
}

export default async (req, context) => {
  try {
    return await handleCodeRequest(req, context, getDataStore());
  } catch (err) {
    console.error("[api/code] error:", err);
    return jsonResponse({ error: "Error interno al generar el código" }, 500);
  }
};

export const config = {
  path: "/api/code",
};
