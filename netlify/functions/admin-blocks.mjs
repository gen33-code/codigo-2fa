import { isRequestAuthenticated } from "../lib/auth.mjs";
import { jsonResponse } from "../lib/client-info.mjs";
import {
  blockIp,
  getDataStore,
  listBlockedIps,
  unblockIp,
} from "../lib/store.mjs";

export async function handleAdminBlocksRequest(req, _context, store) {
  const authed = await isRequestAuthenticated(req, store);
  if (!authed) {
    return jsonResponse({ error: "No autorizado" }, 401);
  }

  if (req.method === "GET") {
    const blocks = await listBlockedIps(store);
    return jsonResponse({ blocks });
  }

  if (req.method === "POST") {
    let body;
    try {
      body = await req.json();
    } catch {
      return jsonResponse({ error: "Cuerpo JSON inválido" }, 400);
    }

    try {
      const record = await blockIp(store, body?.ip, body?.reason || "");
      return jsonResponse({ block: record }, 201);
    } catch (err) {
      return jsonResponse(
        { error: err.message || "Dirección IP inválida" },
        err.status || 400
      );
    }
  }

  if (req.method === "DELETE") {
    const url = new URL(req.url);
    let ip = (url.searchParams.get("ip") || "").trim();
    if (!ip) {
      try {
        const body = await req.json();
        ip = String(body?.ip || "").trim();
      } catch {
        // ignore
      }
    }
    if (!ip) {
      return jsonResponse({ error: "Falta la dirección IP" }, 400);
    }
    await unblockIp(store, ip);
    return jsonResponse({ ok: true, ip });
  }

  return jsonResponse({ error: "Método no permitido" }, 405);
}

export default async (req, context) => {
  try {
    return await handleAdminBlocksRequest(req, context, getDataStore());
  } catch (err) {
    console.error("[api/admin/blocks] error:", err);
    return jsonResponse({ error: "Error interno al gestionar bloqueos" }, 500);
  }
};

export const config = {
  path: "/api/admin/blocks",
};
