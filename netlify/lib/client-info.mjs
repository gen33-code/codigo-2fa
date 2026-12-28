import net from "node:net";

export function normalizeIp(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (s.startsWith("::ffff:")) return s.slice(7);
  return s;
}

export function isValidIp(raw) {
  const ip = normalizeIp(raw);
  return Boolean(ip) && net.isIP(ip) !== 0;
}

export function getClientIp(req, context) {
  const candidates = [
    context?.ip,
    req.headers.get("x-nf-client-connection-ip"),
    (req.headers.get("x-forwarded-for") || "").split(",")[0],
    req.headers.get("client-ip"),
  ];
  for (const c of candidates) {
    const clean = normalizeIp(c);
    if (clean) return clean;
  }
  return "desconocida";
}

export function getClientGeo(context) {
  const geo = context?.geo || {};
  const country = geo.country?.name || geo.country?.code || "";
  const countryCode = geo.country?.code || "";
  const city = geo.city || "";
  const subdivision = geo.subdivision?.name || geo.subdivision?.code || "";
  const parts = [city, country].filter(Boolean);
  return {
    country: country || "Desconocido",
    countryCode,
    city: city || "",
    subdivision,
    locationLabel: parts.length ? parts.join(", ") : "Ubicación desconocida",
  };
}

export function parseUserAgent(uaRaw) {
  const ua = String(uaRaw || "").trim();
  if (!ua) return "Desconocido";

  let os = "Dispositivo";
  if (/iPhone/i.test(ua)) os = "iPhone";
  else if (/iPad/i.test(ua)) os = "iPad";
  else if (/Android/i.test(ua)) os = "Android";
  else if (/Windows NT/i.test(ua)) os = "Windows";
  else if (/Macintosh|Mac OS X/i.test(ua)) os = "macOS";
  else if (/CrOS/i.test(ua)) os = "ChromeOS";
  else if (/Linux/i.test(ua)) os = "Linux";
  else if (/curl|wget|python|node|postman|insomnia|bot|spider|crawler/i.test(ua)) os = "Bot/CLI";

  let browser = "";
  if (/Edg\/|Edge\//i.test(ua)) browser = "Edge";
  else if (/OPR\/|Opera/i.test(ua)) browser = "Opera";
  else if (/SamsungBrowser/i.test(ua)) browser = "Samsung Internet";
  else if (/Firefox\/|FxiOS/i.test(ua)) browser = "Firefox";
  else if (/CriOS|Chrome\//i.test(ua)) browser = "Chrome";
  else if (/Safari\//i.test(ua) && !/Chrome|Chromium/i.test(ua)) browser = "Safari";
  else if (/curl\//i.test(ua)) browser = "curl";

  return browser ? `${os} · ${browser}` : os;
}

export function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      ...extraHeaders,
    },
  });
}

export function santiagoDateKey(input = new Date()) {
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) return "";
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "America/Santiago",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(d);
}
