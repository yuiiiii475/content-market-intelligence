const COOKIE = "cmi_session";
const SESSION_SECONDS = 60 * 60 * 12;
const PERMISSIONS = new Set(["domestic", "novels", "overseas"]);

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
  });
}
function cookieValue(request, name) {
  const raw = request.headers.get("Cookie") || "";
  const item = raw.split(";").map(x => x.trim()).find(x => x.startsWith(name + "="));
  return item ? decodeURIComponent(item.slice(name.length + 1)) : "";
}
function cookieHeader(value, maxAge = SESSION_SECONDS) {
  return `${COOKIE}=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}
async function sha(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
}
async function digestSecret(value, env) {
  return sha(String(env.CODE_PEPPER || "") + ":" + value);
}
async function requestFingerprint(request, env) {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return sha(String(env.LOG_SALT || env.CODE_PEPPER || "cmi") + ":" + ip);
}
function parseCodes(input) {
  return [...new Set(String(input || "").toUpperCase().split(/[+，,;；\s]+/).map(x => x.trim()).filter(Boolean))];
}
function parsePermissions(value) {
  try { return JSON.parse(value || "[]").filter(x => PERMISSIONS.has(x)); } catch { return []; }
}
async function session(request, env) {
  const raw = cookieValue(request, COOKIE);
  if (!raw) return null;
  const tokenHash = await sha(raw);
  const row = await env.DB.prepare(
    "SELECT session_hash, visitor_name, permissions_json, role, expires_at FROM sessions WHERE session_hash = ? AND expires_at > ?"
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  return row || null;
}
async function audit(request, env, data) {
  const fp = await requestFingerprint(request, env);
  await env.DB.prepare(
    "INSERT INTO access_logs (visitor_name, event_type, section, page_path, duration_ms, success, ip_fingerprint, user_agent, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(
    data.visitor_name || "未识别",
    data.event_type,
    data.section || null,
    data.page_path || null,
    Number.isFinite(data.duration_ms) ? Math.max(0, Math.min(data.duration_ms, 86400000)) : null,
    data.success === undefined ? null : (data.success ? 1 : 0),
    fp,
    (request.headers.get("User-Agent") || "").slice(0, 300),
    Math.floor(Date.now() / 1000)
  ).run();
}
function sectionForPath(path) {
  if (/novel|fiction|book/i.test(path)) return "novels";
  if (/overseas|script-library|foreign/i.test(path)) return "overseas";
  return "domestic";
}
async function requireAdmin(request, env) {
  const s = await session(request, env);
  return s && s.role === "admin" ? s : null;
}
async function handle(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "OPTIONS") return new Response(null, { headers: corsHeaders(request, env) });

  if (path === "/api/login" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    const visitor = String(body.name || "").trim().slice(0, 100);
    const suppliedCodes = [...new Set(String(body.codes || "").split(/[+，,;；\\n]+/).map(x => x.trim()).filter(Boolean))];
    if (!visitor || !suppliedCodes.length || suppliedCodes.length > 3 || suppliedCodes.some(x => x.length < 12 || x.length > 256)) return json({ error: "请填写姓名/编号，并输入1至3个有效授权口令（多个口令用 + 分隔）。" }, 400);
    const fp = await requestFingerprint(request, env);
    const attempts = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM access_logs WHERE ip_fingerprint = ? AND event_type = 'login' AND success = 0 AND created_at > ?"
    ).bind(fp, Math.floor(Date.now() / 1000) - 900).first();
    if ((attempts?.n || 0) >= 10) return json({ error: "尝试次数过多，请15分钟后再试。" }, 429);

    const permissions = new Set();
    let valid = true;
    for (const code of suppliedCodes) {
      const codeHash = await digestSecret(code, env);
      const row = await env.DB.prepare(
        "SELECT code_hash, permission, enabled, expires_at FROM access_codes WHERE code_hash = ?"
      ).bind(codeHash).first();
      if (!row || !row.enabled || (row.expires_at && row.expires_at <= Math.floor(Date.now() / 1000))) { valid = false; break; }
      if (PERMISSIONS.has(row.permission)) permissions.add(row.permission);
    }
    if (!valid || permissions.size !== suppliedCodes.length) {
      await audit(request, env, { visitor_name: visitor, event_type: "login", success: false });
      return json({ error: "口令无效、已停用或已过期。" }, 401);
    }
    const token = crypto.randomUUID() + crypto.randomUUID();
    const expires = Math.floor(Date.now() / 1000) + SESSION_SECONDS;
    await env.DB.prepare(
      "INSERT INTO sessions (session_hash, visitor_name, permissions_json, role, expires_at, created_at) VALUES (?, ?, ?, 'visitor', ?, ?)"
    ).bind(await sha(token), visitor, JSON.stringify([...permissions]), expires, Math.floor(Date.now() / 1000)).run();
    await audit(request, env, { visitor_name: visitor, event_type: "login", success: true });
    return json({ ok: true, permissions: [...permissions], expires_at: expires }, 200, { "set-cookie": cookieHeader(token) });
  }

  if (path === "/api/admin/login" && request.method === "POST") {
    const body = await request.json().catch(() => ({}));
    if (!env.ADMIN_SECRET || String(body.secret || "") !== env.ADMIN_SECRET) {
      await audit(request, env, { visitor_name: "管理员登录", event_type: "admin_login", success: false });
      return json({ error: "管理员凭据不正确。" }, 401);
    }
    const token = crypto.randomUUID() + crypto.randomUUID();
    const now = Math.floor(Date.now() / 1000);
    await env.DB.prepare(
      "INSERT INTO sessions (session_hash, visitor_name, permissions_json, role, expires_at, created_at) VALUES (?, '管理员', ?, 'admin', ?, ?)"
    ).bind(await sha(token), JSON.stringify([...PERMISSIONS]), now + SESSION_SECONDS, now).run();
    await audit(request, env, { visitor_name: "管理员", event_type: "admin_login", success: true });
    return json({ ok: true }, 200, { "set-cookie": cookieHeader(token) });
  }

  if (path === "/api/logout" && request.method === "POST") {
    const raw = cookieValue(request, COOKIE);
    if (raw) await env.DB.prepare("DELETE FROM sessions WHERE session_hash = ?").bind(await sha(raw)).run();
    return json({ ok: true }, 200, { "set-cookie": cookieHeader("", 0) });
  }

  if (path === "/api/me" && request.method === "GET") {
    const s = await session(request, env);
    if (!s) return json({ authenticated: false }, 401);
    return json({ authenticated: true, name: s.visitor_name, role: s.role, permissions: parsePermissions(s.permissions_json), expires_at: s.expires_at });
  }

  if (path === "/api/track" && request.method === "POST") {
    const s = await session(request, env);
    if (!s) return json({ error: "请先登录。" }, 401);
    const body = await request.json().catch(() => ({}));
    const section = String(body.section || sectionForPath(String(body.page_path || "")));
    const permissions = parsePermissions(s.permissions_json);
    if (s.role !== "admin" && !permissions.includes(section)) return json({ error: "无权访问该板块。" }, 403);
    await audit(request, env, {
      visitor_name: s.visitor_name,
      event_type: String(body.event_type || "page_view").slice(0, 40),
      section,
      page_path: String(body.page_path || "").slice(0, 500),
      duration_ms: Number(body.duration_ms)
    });
    return json({ ok: true });
  }

  if (path.startsWith("/api/admin/")) {
    const admin = await requireAdmin(request, env);
    if (!admin) return json({ error: "无管理员权限。" }, 403);
    if (path === "/api/admin/summary" && request.method === "GET") {
      const today = Math.floor(Date.now() / 1000) - 86400;
      const [visitors, events, failed, sections] = await Promise.all([
        env.DB.prepare("SELECT COUNT(DISTINCT visitor_name) AS n FROM access_logs WHERE created_at >= ? AND success = 1").bind(today).first(),
        env.DB.prepare("SELECT COUNT(*) AS n FROM access_logs WHERE created_at >= ?").bind(today).first(),
        env.DB.prepare("SELECT COUNT(*) AS n FROM access_logs WHERE created_at >= ? AND success = 0").bind(today).first(),
        env.DB.prepare("SELECT section, COUNT(*) AS n FROM access_logs WHERE created_at >= ? AND section IS NOT NULL GROUP BY section").bind(today).all()
      ]);
      return json({ visitors: visitors?.n || 0, events: events?.n || 0, failed_logins: failed?.n || 0, sections: sections?.results || [] });
    }
    if (path === "/api/admin/logs" && request.method === "GET") {
      const limit = Math.max(1, Math.min(Number(url.searchParams.get("limit") || 100), 500));
      const rows = await env.DB.prepare(
        "SELECT visitor_name, event_type, section, page_path, duration_ms, success, user_agent, created_at FROM access_logs ORDER BY created_at DESC LIMIT ?"
      ).bind(limit).all();
      return json({ logs: rows.results || [] });
    }
    if (path === "/api/admin/codes" && request.method === "GET") {
      const rows = await env.DB.prepare(
        "SELECT code_key, permission, enabled, expires_at, label FROM access_codes ORDER BY code_key"
      ).all();
      return json({ codes: rows.results || [] });
    }
    if (path === "/api/admin/codes" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const key = String(body.code_key || "").toUpperCase();
      const permission = String(body.permission || "");
      const secret = String(body.secret || "");
      if (!["A","B","C"].includes(key) || !PERMISSIONS.has(permission) || secret.length < 12) return json({ error: "口令编号、权限不合法，实际口令至少12位。" }, 400);
      await env.DB.prepare(
        "INSERT INTO access_codes (code_key, code_hash, permission, enabled, expires_at, label) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(code_key) DO UPDATE SET code_hash=excluded.code_hash, permission=excluded.permission, enabled=excluded.enabled, expires_at=excluded.expires_at, label=excluded.label"
      ).bind(key, await digestSecret(secret, env), permission, body.enabled === false ? 0 : 1, body.expires_at || null, String(body.label || key).slice(0, 80)).run();
      return json({ ok: true });
    }
    if (path === "/api/admin/codes" && request.method === "PATCH") {
      const body = await request.json().catch(() => ({}));
      const key = String(body.code_key || "").toUpperCase();
      if (!["A","B","C"].includes(key)) return json({ error: "口令编号不合法。" }, 400);
      await env.DB.prepare("UPDATE access_codes SET enabled = ?, expires_at = ? WHERE code_key = ?")
        .bind(body.enabled === false ? 0 : 1, body.expires_at || null, key).run();
      return json({ ok: true });
    }
    return json({ error: "Not found" }, 404);
  }
  return json({ error: "Not found" }, 404);
}
function corsHeaders(request, env) {
  const origin = request.headers.get("Origin") || "";
  const allowed = (env.ALLOWED_ORIGIN || "").split(",").map(x => x.trim()).filter(Boolean);
  return {
    "Access-Control-Allow-Origin": allowed.includes(origin) ? origin : "null",
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "GET,POST,PATCH,OPTIONS",
    "Vary": "Origin"
  };
}
export default {
  async fetch(request, env) {
    try {
      const response = await handle(request, env);
      const headers = new Headers(response.headers);
      for (const [k,v] of Object.entries(corsHeaders(request, env))) headers.set(k,v);
      headers.set("X-Content-Type-Options", "nosniff");
      headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
      return new Response(response.body, { status: response.status, headers });
    } catch (error) {
      return json({ error: "服务暂时不可用。" }, 500);
    }
  }
};
