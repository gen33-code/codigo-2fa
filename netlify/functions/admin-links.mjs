import { isRequestAuthenticated } from "../lib/auth.mjs";
import { jsonResponse } from "../lib/client-info.mjs";
import {
  createLink,
  deleteLink,
  getDataStore,
  listLinks,
  updateLink,
} from "../lib/store.mjs";
import { generateTOTP, maskSecret, parseSecretOrUri } from "../lib/totp.mjs";

function sanitizeLinkForAdmin(link) {
  let preview = null;
  try {
    preview = generateTOTP(link.secret, {
      algorithm: link.algorithm || "SHA-1",
      digits: link.digits || 6,
      period: link.period || 30,
    });
  } catch {
    preview = null;
  }

  return {
    id: link.id,
    label: link.label,
    note: link.note || "",
    active: link.active !== false,
    expired: Boolean(link.expiresAt && Date.parse(link.expiresAt) <= Date.now()),
    expiresAt: link.expiresAt || null,
    ttlDays: link.ttlDays || null,
    algorithm: link.algorithm || "SHA-1",
    digits: link.digits || 6,
    period: link.period || 30,
    maskedSecret: link.secret ? maskSecret(link.secret) : "••••••••",
    currentCode: preview?.code || null,
    remainingSeconds: preview?.remainingSeconds ?? null,
    createdAt: link.createdAt,
    updatedAt: link.updatedAt || null,
    queryCount: Number(link.queryCount) || 0,
    lastQueryAt: link.lastQueryAt || null,
    lastIp: link.lastIp || null,
  };
}

export async function handleAdminLinksRequest(req, _context, store) {
  const authed = await isRequestAuthenticated(req, store);
  if (!authed) {
    return jsonResponse({ error: "No autorizado" }, 401);
  }

  if (req.method === "GET") {
    const links = await listLinks(store);
    return jsonResponse({
      links: links.map(sanitizeLinkForAdmin),
    });
  }

  if (req.method === "POST") {
    let body;
    try {
      body = await req.json();
    } catch {
      return jsonResponse({ error: "Cuerpo JSON inválido" }, 400);
    }

    let parsed;
    try {
      parsed = parseSecretOrUri(body?.secret);
    } catch (err) {
      return jsonResponse(
        { error: err.message || "Clave secreta o enlace otpauth:// inválido" },
        400
      );
    }

    const label =
      String(body?.label || "").trim() || parsed.label || "Cuenta 2FA";
    const note = String(body?.note || "").trim();

    try {
      const created = await createLink(store, {
        label,
        secret: parsed.secret,
        algorithm: parsed.algorithm,
        digits: parsed.digits,
        period: parsed.period,
        note,
        ttlDays: body?.ttlDays,
      });
      return jsonResponse({ link: sanitizeLinkForAdmin(created) }, 201);
    } catch (err) {
      return jsonResponse(
        { error: err.message || "No se pudo crear el enlace" },
        err.status || 500
      );
    }
  }

  if (req.method === "PATCH") {
    let body;
    try {
      body = await req.json();
    } catch {
      return jsonResponse({ error: "Cuerpo JSON inválido" }, 400);
    }

    const id = String(body?.id || "").trim();
    if (!id) {
      return jsonResponse({ error: "Falta el ID del enlace" }, 400);
    }

    const updated = await updateLink(store, id, {
      active: typeof body.active === "boolean" ? body.active : undefined,
      label: typeof body.label === "string" ? body.label : undefined,
      note: typeof body.note === "string" ? body.note : undefined,
    });

    if (!updated) {
      return jsonResponse({ error: "Enlace no encontrado" }, 404);
    }

    return jsonResponse({ link: sanitizeLinkForAdmin(updated) });
  }

  if (req.method === "DELETE") {
    const url = new URL(req.url);
    let id = (url.searchParams.get("id") || "").trim();
    if (!id) {
      try {
        const body = await req.json();
        id = String(body?.id || "").trim();
      } catch {
        // ignore
      }
    }
    if (!id) {
      return jsonResponse({ error: "Falta el ID del enlace" }, 400);
    }
    await deleteLink(store, id);
    return jsonResponse({ ok: true, id });
  }

  return jsonResponse({ error: "Método no permitido" }, 405);
}

export default async (req, context) => {
  try {
    return await handleAdminLinksRequest(req, context, getDataStore());
  } catch (err) {
    console.error("[api/admin/links] error:", err);
    return jsonResponse({ error: "Error interno al gestionar enlaces" }, 500);
  }
};

export const config = {
  path: "/api/admin/links",
};
