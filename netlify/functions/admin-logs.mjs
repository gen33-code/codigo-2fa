import { isRequestAuthenticated } from "../lib/auth.mjs";
import { jsonResponse, santiagoDateKey } from "../lib/client-info.mjs";
import {
  clearLogs,
  getDataStore,
  getLogs,
  listBlockedIps,
  listLinks,
} from "../lib/store.mjs";

export async function handleAdminLogsRequest(req, _context, store) {
  const authed = await isRequestAuthenticated(req, store);
  if (!authed) {
    return jsonResponse({ error: "No autorizado" }, 401);
  }

  if (req.method === "GET") {
    const url = new URL(req.url);
    const linkIdFilter = (url.searchParams.get("linkId") || "").trim();
    const ipFilter = (url.searchParams.get("ip") || "").trim().toLowerCase();
    const statusFilter = (url.searchParams.get("status") || "").trim();
    const limit = Math.min(
      500,
      Math.max(1, Number(url.searchParams.get("limit") || 200))
    );

    const [allLogs, links, blocks] = await Promise.all([
      getLogs(store),
      listLinks(store),
      listBlockedIps(store),
    ]);

    const todayKey = santiagoDateKey(new Date());
    const totalQueriesToday = allLogs.filter(
      (entry) => santiagoDateKey(entry.timestamp) === todayKey
    ).length;

    let filtered = allLogs;
    if (linkIdFilter) {
      filtered = filtered.filter((e) => e.linkId === linkIdFilter);
    }
    if (ipFilter) {
      filtered = filtered.filter((e) =>
        String(e.ip || "").toLowerCase().includes(ipFilter)
      );
    }
    if (statusFilter) {
      filtered = filtered.filter((e) => e.status === statusFilter);
    }

    const blockedSet = new Set(blocks.map((b) => b.ip));

    return jsonResponse({
      logs: filtered.slice(0, limit).map((e) => ({
        ...e,
        isBlocked: blockedSet.has(e.ip),
      })),
      stats: {
        totalQueriesToday,
        totalQueries: allLogs.length,
        activeLinks: links.filter((l) => l.active !== false).length,
        totalLinks: links.length,
        blockedIps: blocks.length,
      },
    });
  }

  if (req.method === "DELETE") {
    await clearLogs(store);
    return jsonResponse({ ok: true });
  }

  return jsonResponse({ error: "Método no permitido" }, 405);
}

export default async (req, context) => {
  try {
    return await handleAdminLogsRequest(req, context, getDataStore());
  } catch (err) {
    console.error("[api/admin/logs] error:", err);
    return jsonResponse({ error: "Error interno al leer consultas" }, 500);
  }
};

export const config = {
  path: "/api/admin/logs",
};
