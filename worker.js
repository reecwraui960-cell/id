// shorter — single-file Worker (main entry in wrangler.json): API, redirects, analytics.
// Static files live in ./public and are served via env.ASSETS.fetch() fallback below.
// Bindings: env.SHORT_URLS (KV), env.STATS (D1), env.ADMIN_TOKEN (secret), env.ASSETS (static).

const ALLOWED_SLUG_LENGTHS = [4, 5, 6, 7, 8, 9, 10, 12, 16];
const DEFAULT_SLUG_LENGTH = 8;
const CUSTOM_SLUG_MIN = 3;
const CUSTOM_SLUG_MAX = 32;
const MAX_URL_LENGTH = 2048;
const MAX_BODY_BYTES = 16384;
const PUBLIC_RATE_LIMIT = 30;
const API_RATE_WINDOW_SECONDS = 60;

const RESERVED_SLUGS = new Set([
  "admin", "api", "assets", "css", "js", "images", "img", "image",
  "favicon", "robots", "sitemap", "api-docs", "docs",
  "index", "home", "login", "logout", "signin", "signup", "register",
  "dashboard", "static", "fonts", "font", "media", "uploads", "upload",
  "health", "ping", "status", "shorten", "stats", "links", "link",
  "v1", "www", "mail", "help", "support", "about", "contact",
  "terms", "privacy", "new", "create", "edit", "delete",
  "settings", "config", "test", "example", "demo",
  "public", "private", "internal", "system", "app", "web", "site",
]);

const SLUG_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789";
const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
};

const NOT_FOUND_HTML = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>shorter</title>
<style>
body{margin:0;background:#fff;color:#000;font-family:Inter,Arial,Helvetica,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center}
main{text-align:center;padding:24px}
p{color:#555;font-size:15px;margin:0}
strong{display:block;font-size:42px;font-weight:600;margin-bottom:8px}
</style></head>
<body><main><strong>404</strong><p>This link does not exist.</p></main></body></html>`;

const KEY_LIST_SQL = `
  SELECT k.id, k.name, k.key_prefix, k.status, k.rate_limit, k.created_at,
     k.revoked_at, k.last_used_at,
     (SELECT COUNT(*) FROM api_requests r WHERE r.api_key_id = k.id) AS request_count,
     (SELECT COUNT(*) FROM links l WHERE l.api_key_id = k.id) AS link_count
  FROM api_keys k
  ORDER BY k.created_at DESC`;

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function apiError(status, code, message, extraHeaders = {}) {
  return json({ success: false, error: { code, message } }, status, extraHeaders);
}

function corsOptions() {
  return new Response(null, { status: 204, headers: { ...CORS_HEADERS } });
}

function methodNotAllowed() {
  return apiError(405, "METHOD_NOT_ALLOWED", "Method not allowed");
}

function toErrorResponse(error) {
  if (error && typeof error === "object" && error.status && error.code && error.message) {
    return apiError(error.status, error.code, error.message);
  }
  return apiError(500, "INTERNAL_ERROR", "Internal server error");
}

function isConfigured(env) {
  return Boolean(env && env.STATS && env.SHORT_URLS);
}

function originOf(request) {
  return new URL(request.url).origin;
}

function clientIp(request) {
  return (
    request.headers.get("CF-Connecting-IP") ||
    (request.headers.get("X-Forwarded-For") || "").split(",")[0].trim() ||
    "unknown"
  );
}

function decodeSegment(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

// ---------------- Validation ----------------

function validateDestination(raw) {
  if (typeof raw !== "string" || !raw.trim()) return { error: "URL is required" };
  const value = raw.trim();
  if (value.length > MAX_URL_LENGTH) return { error: "URL is too long" };
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { error: "Invalid URL" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { error: "Only http:// and https:// URLs are supported" };
  }
  if (parsed.username || parsed.password) {
    return { error: "URLs with embedded credentials are not supported" };
  }
  return { url: parsed.href };
}

function validateSlugLength(value) {
  if (value === undefined || value === null || value === "") return DEFAULT_SLUG_LENGTH;
  const n = Number(value);
  if (!Number.isInteger(n) || !ALLOWED_SLUG_LENGTHS.includes(n)) return null;
  return n;
}

function normalizeCustomSlug(raw) {
  if (typeof raw !== "string") return { error: "customSlug is required" };
  const slug = raw.trim().toLowerCase();
  if (!slug) return { error: "customSlug is required" };
  if (slug.length < CUSTOM_SLUG_MIN || slug.length > CUSTOM_SLUG_MAX) {
    return { error: `Slug must be between ${CUSTOM_SLUG_MIN} and ${CUSTOM_SLUG_MAX} characters` };
  }
  if (!/^[a-z0-9_-]+$/.test(slug)) {
    return { error: "Slug may contain only Latin letters, digits, hyphens and underscores" };
  }
  if (RESERVED_SLUGS.has(slug)) return { reserved: true, error: "This slug is reserved" };
  return { slug };
}

function conflictingModeError(mode, body) {
  if (!body || typeof body !== "object") return null;
  const hasCustom =
    body.customSlug !== undefined && body.customSlug !== null && body.customSlug !== "";
  const hasLength = body.slugLength !== undefined && body.slugLength !== null;
  if (mode === "automatic" && hasCustom) {
    return "customSlug is not allowed when mode is automatic";
  }
  if (mode === "custom" && hasLength) {
    return "slugLength is not allowed when mode is custom";
  }
  return null;
}

// ---------------- Slug generation ----------------

function generateSlug(length) {
  const chars = new Array(length);
  const limit = 256 - (256 % SLUG_ALPHABET.length);
  let filled = 0;
  while (filled < length) {
    const chunk = new Uint8Array(Math.max(16, length - filled));
    crypto.getRandomValues(chunk);
    for (const byte of chunk) {
      if (filled >= length) break;
      if (byte < limit) {
        chars[filled++] = SLUG_ALPHABET[byte % SLUG_ALPHABET.length];
      }
    }
  }
  return chars.join("");
}

// ---------------- Crypto / keys ----------------

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(text)));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function generateApiKey() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const hex = [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  const secret = `sk_shorter_${hex}`;
  return { secret, prefix: secret.slice(0, 15), hash: await sha256Hex(secret) };
}

async function secretMatches(provided, expected) {
  if (!provided || !expected) return false;
  const [a, b] = await Promise.all([sha256Hex(provided), sha256Hex(expected)]);
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function requireAdmin(request, env) {
  if (!env || !env.ADMIN_TOKEN) return false;
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  return secretMatches(token, env.ADMIN_TOKEN);
}

function mapApiKeyRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    maskedKey: row.key_prefix ? `${row.key_prefix}••••••••` : "••••••••",
    status: row.status,
    rateLimit: row.rate_limit,
    createdAt: row.created_at,
    revokedAt: row.revoked_at || null,
    lastUsedAt: row.last_used_at || null,
    requestCount: Number(row.request_count || 0),
    linkCount: Number(row.link_count || 0),
  };
}

// ---------------- Body parsing ----------------

async function readJson(request) {
  const declared = Number(request.headers.get("Content-Length") || 0);
  if (declared > MAX_BODY_BYTES) {
    return { error: apiError(400, "INVALID_REQUEST", "Request body is too large") };
  }
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
    return { error: apiError(400, "INVALID_REQUEST", "Request body is too large") };
  }
  if (!text.trim()) return { body: {} };
  try {
    const body = JSON.parse(text);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return { error: apiError(400, "INVALID_JSON", "Request body must be a JSON object") };
    }
    return { body };
  } catch {
    return { error: apiError(400, "INVALID_JSON", "Request body must be valid JSON") };
  }
}

// ---------------- Link storage ----------------

function isUniqueViolation(error) {
  return String((error && error.message) || error || "").includes("UNIQUE constraint failed");
}

async function insertLink(env, { slug, destination, creationType, apiKeyId }) {
  await env.STATS.prepare(
    "INSERT INTO links (slug, destination, creation_type, slug_length, api_key_id) VALUES (?, ?, ?, ?, ?)"
  )
    .bind(slug, destination, creationType, slug.length, apiKeyId || null)
    .run();
  try {
    await env.SHORT_URLS.put(slug, destination);
  } catch (error) {
    try {
      await env.STATS.prepare("DELETE FROM links WHERE slug = ?").bind(slug).run();
    } catch {
      // Best-effort rollback; the original error is what the caller reports.
    }
    throw error;
  }
}

async function createShortLink(env, { mode, slugLength, customSlug, destination, creationType, apiKeyId }) {
  if (mode === "custom") {
    const checked = normalizeCustomSlug(customSlug);
    if (checked.reserved) {
      throw { status: 409, code: "SLUG_RESERVED", message: "This slug is reserved" };
    }
    if (checked.error) {
      throw { status: 400, code: "INVALID_SLUG", message: checked.error };
    }
    try {
      await insertLink(env, { slug: checked.slug, destination, creationType, apiKeyId });
    } catch (error) {
      if (isUniqueViolation(error)) {
        throw { status: 409, code: "SLUG_ALREADY_EXISTS", message: "This slug is already taken" };
      }
      throw error;
    }
    return { slug: checked.slug };
  }

  const length = validateSlugLength(slugLength);
  if (length === null) {
    throw {
      status: 400,
      code: "INVALID_SLUG_LENGTH",
      message: `slugLength must be one of: ${ALLOWED_SLUG_LENGTHS.join(", ")}`,
    };
  }
  for (let attempt = 0; attempt < 20; attempt++) {
    const slug = generateSlug(length);
    if (RESERVED_SLUGS.has(slug)) continue;
    try {
      await insertLink(env, { slug, destination, creationType, apiKeyId });
      return { slug };
    } catch (error) {
      if (isUniqueViolation(error)) continue;
      throw error;
    }
  }
  throw {
    status: 500,
    code: "INTERNAL_ERROR",
    message: "Could not generate a unique slug. Try a different length.",
  };
}

// ---------------- Rate limiting ----------------

const buckets = new Map();

function publicRateLimit(key, limit = PUBLIC_RATE_LIMIT, windowMs = 60000) {
  const now = Date.now();
  const current = buckets.get(key);
  if (!current || now - current.start >= windowMs) {
    buckets.set(key, { start: now, count: 1 });
    return { limited: false, remaining: limit - 1, retryAfter: Math.ceil(windowMs / 1000), limit };
  }
  current.count += 1;
  if (current.count > limit) {
    return {
      limited: true,
      remaining: 0,
      retryAfter: Math.max(1, Math.ceil((current.start + windowMs - now) / 1000)),
      limit,
    };
  }
  return { limited: false, remaining: limit - current.count, retryAfter: 0, limit };
}

async function authenticateApiKey(request, env) {
  const header = request.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!token) {
    return { errorResponse: apiError(401, "INVALID_API_KEY", "Missing API key") };
  }
  const hash = await sha256Hex(token);
  const row = await env.STATS.prepare("SELECT * FROM api_keys WHERE key_hash = ?").bind(hash).first();
  if (!row) {
    return { errorResponse: apiError(401, "INVALID_API_KEY", "Invalid API key") };
  }
  if (row.status !== "active") {
    return {
      errorResponse: apiError(403, "API_KEY_REVOKED", "API key has been revoked"),
      apiKey: row,
    };
  }
  return { apiKey: row };
}

async function logApiRequest(env, apiKeyId, endpoint, statusCode) {
  try {
    await env.STATS.prepare(
      "INSERT INTO api_requests (api_key_id, endpoint, status_code) VALUES (?, ?, ?)"
    )
      .bind(apiKeyId || null, endpoint, statusCode)
      .run();
    if (apiKeyId) {
      await env.STATS.prepare("UPDATE api_keys SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(apiKeyId)
        .run();
    }
  } catch {
    // Logging must never break an API response.
  }
}

async function enforceApiRateLimit(env, apiKey) {
  const limit = Number(apiKey.rate_limit) || 60;
  const row = await env.STATS.prepare(
    "SELECT COUNT(*) AS c FROM api_requests WHERE api_key_id = ? AND created_at >= datetime('now', ?)"
  )
    .bind(apiKey.id, `-${API_RATE_WINDOW_SECONDS} seconds`)
    .first();
  const used = Number((row && row.c) || 0);
  const headers = {
    "X-RateLimit-Limit": String(limit),
    "X-RateLimit-Remaining": String(Math.max(0, limit - used - 1)),
  };
  if (used >= limit) {
    return { limited: true, headers: { ...headers, "X-RateLimit-Remaining": "0", "Retry-After": "60" } };
  }
  return { limited: false, headers };
}

// ---------------- User-Agent analytics ----------------

function parseUserAgent(ua) {
  const agent = ua || "";

  let device = "Unknown";
  if (/ipad|tablet/i.test(agent)) device = "Tablet";
  else if (/android/i.test(agent) && !/mobile/i.test(agent)) device = "Tablet";
  else if (/mobile|iphone|ipod|android/i.test(agent)) device = "Mobile";
  else if (/windows|macintosh|mac os|linux|x11|cros/i.test(agent)) device = "Desktop";

  let browser = "Other";
  if (!agent) browser = "Unknown";
  else if (/edg(a|i|e)?\/|edge\//i.test(agent)) browser = "Edge";
  else if (/opr\/|opera/i.test(agent)) browser = "Opera";
  else if (/firefox|fxios/i.test(agent)) browser = "Firefox";
  else if (/crios|chrome\//i.test(agent)) browser = "Chrome";
  else if (/safari\//i.test(agent)) browser = "Safari";

  return { device, browser };
}

function classifyAutomation(ua) {
  const agent = (ua || "").toLowerCase();
  const markers = [
    ["headlesschrome", "Headless Chrome"],
    ["headless chrome", "Headless Chrome"],
    ["playwright", "Playwright"],
    ["puppeteer", "Puppeteer"],
    ["selenium", "Selenium"],
    ["phantomjs", "PhantomJS"],
    ["python-requests", "Python Requests"],
    ["python-urllib", "Python urllib"],
    ["scrapy", "Scrapy"],
    ["curl/", "curl"],
    ["wget", "Wget"],
    ["go-http-client", "Go HTTP client"],
    ["okhttp", "OkHttp"],
    ["java/", "Java HTTP client"],
    ["libwww-perl", "Perl LWP"],
    ["python/", "Python HTTP client"],
    ["aiohttp", "aiohttp"],
    ["httpclient", "HTTP client"],
    ["crawler", "Crawler"],
    ["spider", "Spider"],
    ["bot", "Bot-like User-Agent"],
  ];
  for (const [marker, label] of markers) {
    if (agent.includes(marker)) {
      return { is_bot: 1, reason: `Probable automation: ${label} in User-Agent` };
    }
  }
  return { is_bot: 0, reason: null };
}

// ---------------- Route handlers ----------------

async function handlePublicShorten(request, env) {
  if (!isConfigured(env)) return apiError(500, "INTERNAL_ERROR", "Server is not configured");

  const rate = publicRateLimit(`public:${clientIp(request)}`);
  if (rate.limited) {
    return apiError(429, "RATE_LIMITED", "Too many requests. Try again later.", {
      "X-RateLimit-Limit": String(rate.limit),
      "X-RateLimit-Remaining": "0",
      "Retry-After": String(rate.retryAfter),
    });
  }

  const { body, error } = await readJson(request);
  if (error) return error;

  const destination = validateDestination(body.url);
  if (destination.error) return apiError(400, "INVALID_URL", destination.error);

  const mode = body.mode === undefined || body.mode === null ? "automatic" : body.mode;
  if (mode !== "automatic" && mode !== "custom") {
    return apiError(400, "INVALID_MODE", "mode must be automatic or custom");
  }
  const conflict = conflictingModeError(mode, body);
  if (conflict) return apiError(400, "INVALID_REQUEST", conflict);

  try {
    const { slug } = await createShortLink(env, {
      mode,
      slugLength: body.slugLength,
      customSlug: body.customSlug,
      destination: destination.url,
      creationType: mode,
      apiKeyId: null,
    });
    return json(
      {
        success: true,
        slug,
        shortUrl: `${originOf(request)}/${slug}`,
        destination: destination.url,
        mode,
      },
      201
    );
  } catch (caught) {
    return toErrorResponse(caught);
  }
}

async function adminDenied(request, env) {
  if (!isConfigured(env)) return apiError(500, "INTERNAL_ERROR", "Server is not configured");
  if (!(await requireAdmin(request, env))) {
    return apiError(401, "UNAUTHORIZED", "Invalid admin token");
  }
  return null;
}

async function handleAdminStats(request, env) {
  const denied = await adminDenied(request, env);
  if (denied) return denied;
  try {
    const [overviewRow, countries, devices, browsers, links, keys] = await Promise.all([
      env.STATS.prepare(
        `SELECT
           (SELECT COUNT(*) FROM clicks) AS total_clicks,
           (SELECT COUNT(*) FROM clicks WHERE is_bot = 0) AS human_clicks,
           (SELECT COUNT(*) FROM clicks WHERE is_bot = 1) AS bot_clicks,
           (SELECT COUNT(*) FROM links) AS total_links,
           (SELECT COUNT(*) FROM links WHERE creation_type = 'api') AS api_links,
           (SELECT COUNT(*) FROM api_requests) AS api_requests`
      ).first(),
      env.STATS.prepare(
        `SELECT COALESCE(NULLIF(country, ''), 'Unknown') AS country, COUNT(*) AS count
         FROM clicks GROUP BY country ORDER BY count DESC LIMIT 100`
      ).all(),
      env.STATS.prepare(
        `SELECT COALESCE(NULLIF(device, ''), 'Unknown') AS device, COUNT(*) AS count
         FROM clicks GROUP BY device ORDER BY count DESC LIMIT 100`
      ).all(),
      env.STATS.prepare(
        `SELECT COALESCE(NULLIF(browser, ''), 'Unknown') AS browser, COUNT(*) AS count
         FROM clicks GROUP BY browser ORDER BY count DESC LIMIT 100`
      ).all(),
      env.STATS.prepare(
        `SELECT l.slug, l.destination, l.creation_type, l.slug_length, l.created_at, l.api_key_id,
           COUNT(c.id) AS total_clicks,
           COALESCE(SUM(CASE WHEN c.is_bot = 0 THEN 1 ELSE 0 END), 0) AS human_clicks,
           COALESCE(SUM(CASE WHEN c.is_bot = 1 THEN 1 ELSE 0 END), 0) AS bot_clicks
         FROM links l
         LEFT JOIN clicks c ON c.slug = l.slug
         GROUP BY l.slug
         ORDER BY l.created_at DESC
         LIMIT 500`
      ).all(),
      env.STATS.prepare(KEY_LIST_SQL).all(),
    ]);

    const overview = overviewRow || {};
    return json({
      success: true,
      overview: {
        totalClicks: Number(overview.total_clicks || 0),
        humanClicks: Number(overview.human_clicks || 0),
        botClicks: Number(overview.bot_clicks || 0),
        totalLinks: Number(overview.total_links || 0),
        apiLinks: Number(overview.api_links || 0),
        apiRequests: Number(overview.api_requests || 0),
      },
      countries: (countries.results || []).map((r) => ({ country: r.country, count: Number(r.count || 0) })),
      devices: (devices.results || []).map((r) => ({ device: r.device, count: Number(r.count || 0) })),
      browsers: (browsers.results || []).map((r) => ({ browser: r.browser, count: Number(r.count || 0) })),
      links: (links.results || []).map((r) => ({
        slug: r.slug,
        destination: r.destination,
        creationType: r.creation_type,
        slugLength: r.slug_length,
        createdAt: r.created_at,
        totalClicks: Number(r.total_clicks || 0),
        humanClicks: Number(r.human_clicks || 0),
        botClicks: Number(r.bot_clicks || 0),
      })),
      apiKeys: (keys.results || []).map(mapApiKeyRow),
    });
  } catch {
    return apiError(500, "INTERNAL_ERROR", "Internal server error");
  }
}

async function handleAdminKeysList(request, env) {
  const denied = await adminDenied(request, env);
  if (denied) return denied;
  try {
    const rows = await env.STATS.prepare(KEY_LIST_SQL).all();
    return json({ success: true, apiKeys: (rows.results || []).map(mapApiKeyRow) });
  } catch {
    return apiError(500, "INTERNAL_ERROR", "Internal server error");
  }
}

async function handleAdminKeysCreate(request, env) {
  const denied = await adminDenied(request, env);
  if (denied) return denied;

  const { body, error } = await readJson(request);
  if (error) return error;

  const name = typeof body.name === "string" ? body.name.trim() : "";
  if (!name || name.length > 100) {
    return apiError(400, "INVALID_REQUEST", "name is required (max 100 characters)");
  }
  let rateLimit = 60;
  if (body.rateLimit !== undefined && body.rateLimit !== null) {
    const parsed = Number(body.rateLimit);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 100000) {
      return apiError(400, "INVALID_REQUEST", "rateLimit must be an integer between 1 and 100000");
    }
    rateLimit = parsed;
  }

  try {
    const generated = await generateApiKey();
    const id = crypto.randomUUID();
    await env.STATS.prepare(
      "INSERT INTO api_keys (id, name, key_hash, key_prefix, status, rate_limit) VALUES (?, ?, ?, ?, 'active', ?)"
    )
      .bind(id, name, generated.hash, generated.prefix, rateLimit)
      .run();
    const row = await env.STATS.prepare(
      `SELECT k.id, k.name, k.key_prefix, k.status, k.rate_limit, k.created_at,
         k.revoked_at, k.last_used_at, 0 AS request_count, 0 AS link_count
       FROM api_keys k WHERE k.id = ?`
    )
      .bind(id)
      .first();
    return json({ success: true, secret: generated.secret, apiKey: mapApiKeyRow(row) }, 201);
  } catch {
    return apiError(500, "INTERNAL_ERROR", "Internal server error");
  }
}

async function fetchKeyRow(env, id) {
  return env.STATS.prepare(
    `SELECT k.id, k.name, k.key_prefix, k.status, k.rate_limit, k.created_at,
       k.revoked_at, k.last_used_at,
       (SELECT COUNT(*) FROM api_requests r WHERE r.api_key_id = k.id) AS request_count,
       (SELECT COUNT(*) FROM links l WHERE l.api_key_id = k.id) AS link_count
     FROM api_keys k WHERE k.id = ?`
  )
    .bind(id)
    .first();
}

async function handleAdminKeyDelete(request, env, id) {
  const denied = await adminDenied(request, env);
  if (denied) return denied;
  try {
    const existing = await fetchKeyRow(env, id);
    if (!existing) return apiError(404, "NOT_FOUND", "API key not found");
    await env.STATS.prepare(
      "UPDATE api_keys SET status = 'revoked', revoked_at = CURRENT_TIMESTAMP WHERE id = ?"
    )
      .bind(id)
      .run();
    const row = await fetchKeyRow(env, id);
    return json({ success: true, apiKey: mapApiKeyRow(row) });
  } catch {
    return apiError(500, "INTERNAL_ERROR", "Internal server error");
  }
}

async function handleAdminKeyPatch(request, env, id) {
  const denied = await adminDenied(request, env);
  if (denied) return denied;

  const { body, error } = await readJson(request);
  if (error) return error;

  const fields = [];
  const values = [];

  if (body.rateLimit !== undefined) {
    const parsed = Number(body.rateLimit);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 100000) {
      return apiError(400, "INVALID_REQUEST", "rateLimit must be an integer between 1 and 100000");
    }
    fields.push("rate_limit = ?");
    values.push(parsed);
  }
  if (body.name !== undefined) {
    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name || name.length > 100) {
      return apiError(400, "INVALID_REQUEST", "name must be 1-100 characters");
    }
    fields.push("name = ?");
    values.push(name);
  }
  if (body.status !== undefined) {
    if (body.status !== "active" && body.status !== "revoked") {
      return apiError(400, "INVALID_REQUEST", "status must be active or revoked");
    }
    fields.push("status = ?");
    values.push(body.status);
    fields.push(body.status === "revoked" ? "revoked_at = CURRENT_TIMESTAMP" : "revoked_at = NULL");
  }
  if (!fields.length) {
    return apiError(400, "INVALID_REQUEST", "Nothing to update");
  }

  try {
    const existing = await fetchKeyRow(env, id);
    if (!existing) return apiError(404, "NOT_FOUND", "API key not found");
    values.push(id);
    await env.STATS.prepare(`UPDATE api_keys SET ${fields.join(", ")} WHERE id = ?`)
      .bind(...values)
      .run();
    const row = await fetchKeyRow(env, id);
    return json({ success: true, apiKey: mapApiKeyRow(row) });
  } catch {
    return apiError(500, "INTERNAL_ERROR", "Internal server error");
  }
}

async function withApiKey(request, env, endpoint, handler) {
  if (!isConfigured(env)) return apiError(500, "INTERNAL_ERROR", "Server is not configured");

  const auth = await authenticateApiKey(request, env);
  if (auth.errorResponse) {
    await logApiRequest(env, auth.apiKey ? auth.apiKey.id : null, endpoint, auth.errorResponse.status);
    return auth.errorResponse;
  }
  const apiKey = auth.apiKey;

  const rate = await enforceApiRateLimit(env, apiKey);
  if (rate.limited) {
    await logApiRequest(env, apiKey.id, endpoint, 429);
    return apiError(429, "RATE_LIMITED", "Too many requests. Try again later.", rate.headers);
  }

  const response = await handler(apiKey, rate.headers);
  await logApiRequest(env, apiKey.id, endpoint, response.status);
  return response;
}

async function handleV1Shorten(request, env) {
  return withApiKey(request, env, "/api/v1/shorten", async (apiKey, rateHeaders) => {
    const { body, error } = await readJson(request);
    if (error) return error;

    const destination = validateDestination(body.url);
    if (destination.error) return apiError(400, "INVALID_URL", destination.error, rateHeaders);

    const mode = body.mode;
    if (mode !== "automatic" && mode !== "custom") {
      return apiError(400, "INVALID_MODE", "mode must be automatic or custom", rateHeaders);
    }
    const conflict = conflictingModeError(mode, body);
    if (conflict) return apiError(400, "INVALID_REQUEST", conflict, rateHeaders);

    try {
      const { slug } = await createShortLink(env, {
        mode,
        slugLength: body.slugLength,
        customSlug: body.customSlug,
        destination: destination.url,
        creationType: "api",
        apiKeyId: apiKey.id,
      });
      return json(
        {
          success: true,
          slug,
          shortUrl: `${originOf(request)}/${slug}`,
          destination: destination.url,
          mode,
        },
        201,
        rateHeaders
      );
    } catch (caught) {
      const errResponse = toErrorResponse(caught);
      const payload = await errResponse.clone().json().catch(() => null);
      if (payload) return json(payload, errResponse.status, rateHeaders);
      return errResponse;
    }
  });
}

async function handleV1Links(request, env) {
  return withApiKey(request, env, "/api/v1/links", async (apiKey, rateHeaders) => {
    try {
      const url = new URL(request.url);
      const rawLimit = Number(url.searchParams.get("limit"));
      const rawOffset = Number(url.searchParams.get("offset"));
      const limit = Number.isInteger(rawLimit) && rawLimit > 0 ? Math.min(rawLimit, 500) : 100;
      const offset = Number.isInteger(rawOffset) && rawOffset > 0 ? rawOffset : 0;

      const [totalRow, rows] = await Promise.all([
        env.STATS.prepare("SELECT COUNT(*) AS c FROM links WHERE api_key_id = ?")
          .bind(apiKey.id)
          .first(),
        env.STATS.prepare(
          `SELECT slug, destination, creation_type, slug_length, created_at
           FROM links WHERE api_key_id = ?
           ORDER BY created_at DESC
           LIMIT ? OFFSET ?`
        )
          .bind(apiKey.id, limit, offset)
          .all(),
      ]);

      const origin = originOf(request);
      return json(
        {
          success: true,
          total: Number((totalRow && totalRow.c) || 0),
          limit,
          offset,
          links: (rows.results || []).map((r) => ({
            slug: r.slug,
            shortUrl: `${origin}/${r.slug}`,
            destination: r.destination,
            creationType: r.creation_type,
            slugLength: r.slug_length,
            createdAt: r.created_at,
          })),
        },
        200,
        rateHeaders
      );
    } catch {
      return apiError(500, "INTERNAL_ERROR", "Internal server error", rateHeaders);
    }
  });
}

async function handleV1LinkInfo(request, env, slug) {
  return withApiKey(request, env, "/api/v1/links/:slug", async (apiKey, rateHeaders) => {
    try {
      const row = await env.STATS.prepare(
        `SELECT l.slug, l.destination, l.creation_type, l.slug_length, l.created_at,
           COUNT(c.id) AS total_clicks,
           COALESCE(SUM(CASE WHEN c.is_bot = 0 THEN 1 ELSE 0 END), 0) AS human_clicks,
           COALESCE(SUM(CASE WHEN c.is_bot = 1 THEN 1 ELSE 0 END), 0) AS bot_clicks
         FROM links l
         LEFT JOIN clicks c ON c.slug = l.slug
         WHERE l.slug = ? AND l.api_key_id = ?
         GROUP BY l.slug`
      )
        .bind(slug, apiKey.id)
        .first();

      if (!row) return apiError(404, "NOT_FOUND", "Link not found", rateHeaders);

      return json(
        {
          success: true,
          slug: row.slug,
          shortUrl: `${originOf(request)}/${row.slug}`,
          destination: row.destination,
          creationType: row.creation_type,
          slugLength: row.slug_length,
          createdAt: row.created_at,
          totalClicks: Number(row.total_clicks || 0),
          humanClicks: Number(row.human_clicks || 0),
          botClicks: Number(row.bot_clicks || 0),
        },
        200,
        rateHeaders
      );
    } catch {
      return apiError(500, "INTERNAL_ERROR", "Internal server error", rateHeaders);
    }
  });
}

async function handleV1LinkStats(request, env, slug) {
  return withApiKey(request, env, "/api/v1/links/:slug/stats", async (apiKey, rateHeaders) => {
    try {
      const link = await env.STATS.prepare(
        "SELECT slug, destination FROM links WHERE slug = ? AND api_key_id = ?"
      )
        .bind(slug, apiKey.id)
        .first();
      if (!link) return apiError(404, "NOT_FOUND", "Link not found", rateHeaders);

      const [totals, countries, devices, browsers] = await Promise.all([
        env.STATS.prepare(
          `SELECT COUNT(*) AS total,
             COALESCE(SUM(CASE WHEN is_bot = 0 THEN 1 ELSE 0 END), 0) AS human,
             COALESCE(SUM(CASE WHEN is_bot = 1 THEN 1 ELSE 0 END), 0) AS bots
           FROM clicks WHERE slug = ?`
        )
          .bind(slug)
          .first(),
        env.STATS.prepare(
          `SELECT COALESCE(NULLIF(country, ''), 'Unknown') AS country, COUNT(*) AS count
           FROM clicks WHERE slug = ? GROUP BY country ORDER BY count DESC LIMIT 100`
        )
          .bind(slug)
          .all(),
        env.STATS.prepare(
          `SELECT COALESCE(NULLIF(device, ''), 'Unknown') AS device, COUNT(*) AS count
           FROM clicks WHERE slug = ? GROUP BY device ORDER BY count DESC LIMIT 100`
        )
          .bind(slug)
          .all(),
        env.STATS.prepare(
          `SELECT COALESCE(NULLIF(browser, ''), 'Unknown') AS browser, COUNT(*) AS count
           FROM clicks WHERE slug = ? GROUP BY browser ORDER BY count DESC LIMIT 100`
        )
          .bind(slug)
          .all(),
      ]);

      return json(
        {
          success: true,
          slug: link.slug,
          shortUrl: `${originOf(request)}/${link.slug}`,
          destination: link.destination,
          totalClicks: Number((totals && totals.total) || 0),
          humanClicks: Number((totals && totals.human) || 0),
          botClicks: Number((totals && totals.bots) || 0),
          byCountry: (countries.results || []).map((r) => ({ country: r.country, count: Number(r.count || 0) })),
          byDevice: (devices.results || []).map((r) => ({ device: r.device, count: Number(r.count || 0) })),
          byBrowser: (browsers.results || []).map((r) => ({ browser: r.browser, count: Number(r.count || 0) })),
        },
        200,
        rateHeaders
      );
    } catch {
      return apiError(500, "INTERNAL_ERROR", "Internal server error", rateHeaders);
    }
  });
}

async function handleRedirect(request, env, ctx, slug) {
  let destination = null;
  try {
    if (env.SHORT_URLS) destination = await env.SHORT_URLS.get(slug);
  } catch {
    destination = null;
  }
  if (!destination && env.STATS) {
    try {
      const row = await env.STATS.prepare("SELECT destination FROM links WHERE slug = ?")
        .bind(slug)
        .first();
      if (row && row.destination) {
        destination = row.destination;
        if (env.SHORT_URLS) {
          try {
            if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(env.SHORT_URLS.put(slug, destination));
            else env.SHORT_URLS.put(slug, destination);
          } catch {
            // KV repopulation is best-effort.
          }
        }
      }
    } catch {
      destination = null;
    }
  }

  if (!destination) {
    return new Response(NOT_FOUND_HTML, {
      status: 404,
      headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" },
    });
  }

  const userAgent = request.headers.get("User-Agent") || "";
  const { device, browser } = parseUserAgent(userAgent);
  const { is_bot, reason } = classifyAutomation(userAgent);
  let country = "Unknown";
  try {
    country = (request.cf && request.cf.country) || request.headers.get("CF-IPCountry") || "Unknown";
  } catch {
    country = "Unknown";
  }
  if (!country || country === "XX" || country === "T1") country = "Unknown";

  const recordClick = async () => {
    try {
      await env.STATS.prepare(
        "INSERT INTO clicks (slug, country, device, browser, is_bot, reason) VALUES (?, ?, ?, ?, ?, ?)"
      )
        .bind(slug, String(country).toUpperCase(), device, browser, is_bot, reason)
        .run();
    } catch {
      // Intentionally swallowed: analytics errors never block redirects.
    }
  };

  if (env.STATS) {
    try {
      if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(recordClick());
      else recordClick();
    } catch {
      recordClick();
    }
  }

  return Response.redirect(destination, 302);
}

// ---------------- Static assets + router ----------------

function serveAsset(request, env, pathname) {
  if (!env.ASSETS || typeof env.ASSETS.fetch !== "function") {
    return new Response("Not Found", { status: 404 });
  }
  const url = new URL(request.url);
  url.pathname = pathname;
  url.search = "";
  const assetRequest = new Request(url.toString(), { method: request.method, headers: request.headers });
  return env.ASSETS.fetch(assetRequest);
}

async function handleApi(request, env, path, method) {
  if (method === "OPTIONS") return corsOptions();

  if (path === "/api/shorten") {
    if (method !== "POST") return methodNotAllowed();
    return handlePublicShorten(request, env);
  }
  if (path === "/api/stats") {
    if (method !== "GET") return methodNotAllowed();
    return handleAdminStats(request, env);
  }
  if (path === "/api/admin/keys") {
    if (method === "GET") return handleAdminKeysList(request, env);
    if (method === "POST") return handleAdminKeysCreate(request, env);
    return methodNotAllowed();
  }
  const keyMatch = path.match(/^\/api\/admin\/keys\/([^/]+)$/);
  if (keyMatch) {
    const id = decodeSegment(keyMatch[1]);
    if (method === "DELETE") return handleAdminKeyDelete(request, env, id);
    if (method === "PATCH") return handleAdminKeyPatch(request, env, id);
    return methodNotAllowed();
  }
  if (path === "/api/v1/shorten") {
    if (method !== "POST") return methodNotAllowed();
    return handleV1Shorten(request, env);
  }
  if (path === "/api/v1/links") {
    if (method !== "GET") return methodNotAllowed();
    return handleV1Links(request, env);
  }
  const statsMatch = path.match(/^\/api\/v1\/links\/([^/]+)\/stats$/);
  if (statsMatch) {
    if (method !== "GET") return methodNotAllowed();
    return handleV1LinkStats(request, env, decodeSegment(statsMatch[1]).toLowerCase());
  }
  const linkMatch = path.match(/^\/api\/v1\/links\/([^/]+)$/);
  if (linkMatch) {
    if (method !== "GET") return methodNotAllowed();
    return handleV1LinkInfo(request, env, decodeSegment(linkMatch[1]).toLowerCase());
  }

  return apiError(404, "NOT_FOUND", "Route not found");
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    try {
      if (path.startsWith("/api/")) {
        return await handleApi(request, env, path, method);
      }

      if (method === "OPTIONS") return corsOptions();

      if (method !== "GET" && method !== "HEAD") {
        return serveAsset(request, env, path);
      }

      if (path === "/api-docs") return serveAsset(request, env, "/api-docs.html");
      if (path === "/" || path.includes(".")) return serveAsset(request, env, path);

      const slug = decodeSegment(path.slice(1)).toLowerCase();
      if (!slug || slug.includes("/") || RESERVED_SLUGS.has(slug)) {
        return serveAsset(request, env, path);
      }

      return await handleRedirect(request, env, ctx, slug);
    } catch (error) {
      if (path.startsWith("/api/")) return toErrorResponse(error);
      try {
        return serveAsset(request, env, path);
      } catch {
        return new Response("Not Found", { status: 404 });
      }
    }
  },
};
