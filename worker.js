/**
 * Package Intel MCP — Datakoot
 * Keyless Model Context Protocol server giving AI agents live package intelligence
 * across npm, PyPI, and crates.io: metadata, versions, popularity, dependencies,
 * known advisories, and a composite "health" signal for install decisions.
 *
 * Data sources (all public, keyless, metadata-only):
 *   - npm registry            https://registry.npmjs.org
 *   - npm downloads           https://api.npmjs.org
 *   - PyPI JSON API           https://pypi.org/pypi
 *   - crates.io API           https://crates.io/api/v1
 *   - deps.dev (Google OSI)   https://api.deps.dev/v3   (deps + advisories, cross-ecosystem)
 *
 * Cloudflare Worker (module). Bindings: KV "RL" (licence-key cache), D1 "QUOTA_DB" (call counter).
 */

const POLAR_ORG = "7f455043-0b15-4a1c-b7a0-9c06c9f3b95e";
const CHECKOUT = "https://buy.polar.sh/polar_cl_Q9y3qLrNbtsssN3w5m8SK56oNcruwrmxLEPnd34oAZf";
const FREE_LIMIT = 100;          // anonymous, keyless, per UTC day
const PRO_INCLUDED = 50000;      // calls included in Pro each month
const UA = "Datakoot-Package-Intel/1.0 (+https://datakoot.com; contact@datakoot.com)";
const SERVER = { name: "package-intel", version: "2.0.0" };
const ECO = { npm: "npm", pypi: "pypi", cargo: "cargo", crates: "cargo", pip: "pypi" }; // aliases -> deps.dev system

/* ------------------------------------------------------------------ helpers */
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, X-Datakoot-Key, Authorization, Mcp-Session-Id, mcp-protocol-version",
};
const json = (obj, status = 200, extra = {}) =>
  new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", ...CORS, ...extra } });

async function getJSON(url, { ttl = 3600 } = {}) {
  const cache = caches.default; const ckey = new Request(url, { method: "GET" });
  const hit = await cache.match(ckey); if (hit) { try { return await hit.json(); } catch (e) {} }
  const up = dkUpstreamFor(url); if (up) { const n = await dkUpstreamCount(up); if (n !== null && n > up.limit) return dkBusy(up); }
  const r = await fetch(url, { headers: { "User-Agent": UA, Accept: "application/json" } });
  if (r.status === 404) return { _notfound: true };
  if (!r.ok) return { _error: `upstream ${r.status}` };
  const txt = await r.text();
  try { await cache.put(ckey, new Response(txt, { headers: { "Content-Type": "application/json", "Cache-Control": "max-age=" + ttl } })); } catch (e) {}
  try { return JSON.parse(txt); } catch (e) { return { _error: "bad json from upstream" }; }
}

function normEco(input) {
  const k = String(input || "").toLowerCase().trim();
  return ECO[k] || null;
}

/* ----------------------------------------------------- quota: D1 (atomic) */
/**
 * The free-tier counter used to live in KV. KV caches reads at the edge and is
 * eventually consistent, so a read-modify-write counter loses increments under
 * any real concurrency — measured against production on 2026-08-29: seven
 * consecutive calls moved the counter by three, and once moved it backwards.
 *
 * The counter now lives in D1 (SQLite). One INSERT ... ON CONFLICT DO UPDATE
 * ... RETURNING statement reads, increments and returns the new value inside a
 * single transaction, so there is no window between the read and the write and
 * no increment can be lost. Verified against production on security-intel:
 * 731 calls fired, 731 counted, and every call past 100 refused.
 *
 * Database "datakoot-quota", binding QUOTA_DB:
 *   CREATE TABLE quota (k TEXT PRIMARY KEY, period TEXT NOT NULL,
 *                       n INTEGER NOT NULL, updated INTEGER NOT NULL DEFAULT 0);
 *   CREATE INDEX quota_period ON quota(period);
 * One row per caller, reused across periods, so the table grows with the number
 * of distinct callers rather than with time.
 */
const BUMP_SQL =
  "INSERT INTO quota (k, period, n, updated) VALUES (?1, ?2, 1, ?3) " +
  "ON CONFLICT(k) DO UPDATE SET " +
  "n = CASE WHEN quota.period = excluded.period THEN quota.n + 1 ELSE 1 END, " +
  "period = excluded.period, updated = excluded.updated " +
  "RETURNING n";

/** Count this call and return the caller's running total for the period. */
async function bump(env, k, period) {
  const row = await env.QUOTA_DB.prepare(BUMP_SQL)
    .bind(k, period, Math.floor(Date.now() / 1000))
    .first();
  const n = row && row.n;
  if (typeof n !== "number") throw new Error("quota: no row returned");
    await dkDaily(env, k, period);
  return n;
}

/* Identify a caller without storing an identity.
 *
 * This is an HMAC, not a plain hash, and the key is a 256-bit secret held only
 * in the Worker's environment (IP_SALT). That distinction matters: a plain
 * SHA-256 of an IPv4 address is reversible by anyone who has the code, because
 * there are only 4.3 billion addresses to try. Keyed, it is not reversible
 * without the secret — which is never stored beside the data it protects.
 *
 * If IP_SALT is ever unset the function still works, unkeyed, so a missing
 * secret degrades privacy rather than taking the service down.
 */
let DK_SALT = null, DK_KEY = null;
// --- Global upstream circuit breaker + edge caching (shared across callers/colos/IPs) ---
// Caching absorbs repeated queries; the breaker caps distinct-query pressure on the
// package registries so a flood cannot get Datakoot rate-limited by npm/PyPI/crates.
// Counts only origin hits (cache misses). Trips to an honest "briefly busy, retry".
// Fails open on any D1 problem.
let DK_QDB = null;
const DK_UP_LIMITS = [
  { host: "registry.npmjs.org", key: "npm", win: 10, limit: 100 },
  { host: "api.npmjs.org",      key: "npm", win: 10, limit: 100 },
  { host: "pypi.org",           key: "pypi", win: 10, limit: 100 },
  { host: "crates.io",          key: "crates", win: 10, limit: 100 },
  { host: "api.deps.dev",       key: "depsdev", win: 10, limit: 60 },
];
function dkUpstreamFor(url) {
  try { const h = new URL(url).hostname; for (const x of DK_UP_LIMITS) if (x.host === h) return x; return null; }
  catch (e) { return null; }
}
const DK_UP_SQL = "INSERT INTO upstream_rl (k, n, exp) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET n = n + 1 RETURNING n";
async function dkUpstreamCount(u) {
  if (!DK_QDB) return null;
  const now = Math.floor(Date.now() / 1000); const bucket = Math.floor(now / u.win);
  try { const row = await DK_QDB.prepare(DK_UP_SQL).bind("up:" + u.key + ":" + bucket, (bucket + 1) * u.win).first();
        return row && typeof row.n === "number" ? row.n : null; }
  catch (e) { return null; }
}
function dkBusy(u) {
  return { _busy: true, _error: "Datakoot is briefly pausing calls to " + u.key.toUpperCase() +
    " to stay within its fair-use rate limit. This is a short, deliberate pause on our side, NOT an outage and NOT a statement about your query - retry in a few seconds." };
}
async function dkMacKey() {
  if (!DK_KEY) {
    DK_KEY = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(DK_SALT || "dk1-unsalted"),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  }
  return DK_KEY;
}
async function sha96(s) {
  const b = await crypto.subtle.sign("HMAC", await dkMacKey(), new TextEncoder().encode(s));
  return [...new Uint8Array(b)].slice(0, 12).map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function callerKey(request) {
  return "ip:" + (await sha96("dk1:" + (request.headers.get("CF-Connecting-IP") || "anon")));
}

/* --------------------------------------------------------------- paywall */
async function checkAccess(request, env) {
  // Internal Datakoot services (Koot, the x402 gateway) authenticate with a shared secret and are not metered, so a
  // burst through them can never drain a customer's or the founder's Pro allowance. Nothing else changes.
  if (env.DK_INTERNAL) { const _ik = request.headers.get("X-DK-Internal") || ""; if (_ik.length === String(env.DK_INTERNAL).length && _ik === String(env.DK_INTERNAL)) return { ok: true, allowed: true, pro: true, internal: true, remaining: null, limit: null, used: null, headers: {}, meta: "" }; }
  const auth = request.headers.get("Authorization") || "";
  const key = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";

  // ---- Pro: validate the licence key, then meter against the included allowance
  if (key) {
    let pro = false;
    if (env.RL) { try { if (await env.RL.get("pk:" + (await sha96("dk1:" + key)))) pro = true; } catch {} }
    if (!pro) {
      try {
        var __dkSure = false; const v = await fetch("https://api.polar.sh/v1/customer-portal/license-keys/validate", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ key, organization_id: POLAR_ORG }),
        }); __dkSure = v.ok || v.status === 400 || v.status === 404 || v.status === 422;
        if (v.ok) {
          const d = await v.json().catch(() => ({}));
          if (d && (!("status" in d) ? (d.valid || d.id) : d.status === "granted")) {
            pro = true;
            if (env.RL) { try { await env.RL.put("pk:" + (await sha96("dk1:" + key)), "1", { expirationTtl: 3600 }); } catch {} }
          }
        }
      } catch { /* upstream down: fall through to the invalid-key branch */ }
    }
    if (pro && __dkSure && env.RL) { try { await env.RL.put("pkok:" + (await sha96("dk1:" + key)), "1", { expirationTtl: 2592000 }); } catch (e) {} }
    /* Polar hiccup (429/5xx/network): honour a key that validated within 30 days. Only an explicit "no" rejects. */
    if (!pro && !__dkSure && env.RL) { try { if (await env.RL.get("pkok:" + (await sha96("dk1:" + key)))) pro = true; } catch (e) {} }
    if (!pro) {
      // A supplied key that does not validate used to fall silently back to the
      // free tier, so a paying customer with a typo looked throttled for no reason.
      return { ok: false, pro: false, remaining: 0, limit: FREE_LIMIT, reason: "invalid_key" };
    }
    // Pro: 50,000 calls a month, no daily limit. When the month's bucket is spent
    // we do NOT cut a paying customer off -- they soft-fall-back to the free tier
    // (100/day) for the rest of the month, or top up. Never a hard wall.
    if (env.QUOTA_DB) {
      try {
        const month = new Date().toISOString().slice(0, 7);
        const used = await bump(env, "pro:" + (await sha96("dk1:" + key)), month);
        if (used <= PRO_INCLUDED)
          return { ok: true, pro: true, used, included: PRO_INCLUDED, remaining: PRO_INCLUDED - used, limit: null };
        // bucket spent -> fall through to the free-tier check below (soft fallback)
      } catch (e) { console.error("QUOTA error (pro):", e && e.message); return { ok: true, pro: true, remaining: null, limit: null }; }
    } else {
      return { ok: true, pro: true, remaining: null, limit: null };
    }
  }

  // ---- Free: anonymous, keyless, 100 a day
  if (!env.QUOTA_DB) {
    // Fail OPEN so a misconfiguration never takes the API down — but say so.
    // The previous version failed open silently, which is how a completely
    // non-functional paywall stayed invisible for months.
    console.error("DATAKOOT METERING DISABLED: env.QUOTA_DB is not bound");
    return { ok: true, pro: false, remaining: null, limit: null, metered: false };
  }
  const day = new Date().toISOString().slice(0, 10);
  let n;
  try {
    n = await bump(env, await callerKey(request), day);
  } catch (e) {
    console.error("DATAKOOT METERING ERROR, failing open:", e && e.message);
    return { ok: true, pro: false, remaining: null, limit: null, metered: false };
  }
  // The Nth call writes n = N, so call FREE_LIMIT is the last allowed one and
  // call FREE_LIMIT + 1 is the first refused one.
  if (n > FREE_LIMIT) return { ok: false, pro: false, used: n, remaining: 0, limit: FREE_LIMIT, reason: "free_limit" };
  return { ok: true, pro: false, used: n, remaining: FREE_LIMIT - n, limit: FREE_LIMIT, metered: true };
}

/* Headers so a developer can watch the meter instead of guessing. */
function quotaHeaders(a) {
  if (!a || a.pro || a.limit == null) return {};
  const t = new Date();
  return {
    "X-RateLimit-Limit": String(a.limit),
    "X-RateLimit-Remaining": String(a.remaining == null ? a.limit : a.remaining),
    "X-RateLimit-Reset": String(Math.floor(Date.UTC(t.getUTCFullYear(), t.getUTCMonth(), t.getUTCDate() + 1) / 1000)),
  };
}

/* ------------------------------------------------------------- data layer */
async function npmMeta(name) {
  const d = await getJSON(`https://registry.npmjs.org/${encodeURIComponent(name)}`);
  if (d._notfound || d._error) return d;
  const latest = d["dist-tags"] && d["dist-tags"].latest;
  const v = latest && d.versions ? d.versions[latest] : {};
  return {
    ecosystem: "npm", name: d.name, version: latest,
    description: d.description || (v && v.description) || null,
    license: (v && v.license) || d.license || null,
    homepage: d.homepage || null,
    repository: v && v.repository ? (v.repository.url || v.repository) : (d.repository && (d.repository.url || d.repository)) || null,
    maintainers: (d.maintainers || []).map((m) => m.name).slice(0, 10),
    published: d.time && latest ? d.time[latest] : null,
    last_publish: d.time && d.time.modified ? d.time.modified : null,
    deprecated: !!(v && v.deprecated),
    version_count: d.versions ? Object.keys(d.versions).length : null,
  };
}
async function pypiMeta(name) {
  const d = await getJSON(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
  if (d._notfound || d._error) return d;
  const i = d.info || {};
  const urls = i.project_urls || {};
  return {
    ecosystem: "pypi", name: i.name, version: i.version,
    description: i.summary || null,
    license: i.license || (i.classifiers || []).find((c) => c.startsWith("License ::")) || null,
    homepage: i.home_page || urls.Homepage || urls.Home || null,
    repository: urls.Source || urls.Repository || urls["Source Code"] || null,
    maintainers: [i.author, i.maintainer].filter(Boolean).slice(0, 10),
    published: null,
    deprecated: false,
    requires_python: i.requires_python || null,
    version_count: d.releases ? Object.keys(d.releases).length : null,
  };
}
async function cratesMeta(name) {
  const d = await getJSON(`https://crates.io/api/v1/crates/${encodeURIComponent(name)}`);
  if (d._notfound || d._error || !d.crate) return d._notfound || d._error ? d : { _notfound: true };
  const c = d.crate;
  const newest = (d.versions || []).find((v) => v.num === c.max_stable_version) || (d.versions || [])[0] || {};
  return {
    ecosystem: "cargo", name: c.name, version: c.max_stable_version || c.max_version,
    description: c.description || null,
    license: newest.license || null,
    homepage: c.homepage || null,
    repository: c.repository || null,
    maintainers: [],
    published: c.updated_at || null,
    deprecated: false,
    version_count: (d.versions || []).length,
  };
}
async function metaFor(system, name) {
  if (system === "npm") return npmMeta(name);
  if (system === "pypi") return pypiMeta(name);
  if (system === "cargo") return cratesMeta(name);
  return { _error: "unknown ecosystem" };
}

async function downloadsFor(system, name) {
  if (system === "npm") {
    const d = await getJSON(`https://api.npmjs.org/downloads/point/last-month/${encodeURIComponent(name)}`);
    return d && !d._error ? { ecosystem: "npm", last_month: d.downloads ?? null } : d;
  }
  if (system === "pypi") {
    // PyPI's official API does not expose per-package download counts (they live in a
    // Google BigQuery public dataset). We deliberately avoid third-party stat mirrors to
    // keep every source cleanly licensable for resale.
    return { ecosystem: "pypi", downloads: null, note: "PyPI does not publish per-package download counts through its official API. Use package_health and package_info for maintenance and adoption signals instead." };
  }
  if (system === "cargo") {
    const d = await getJSON(`https://crates.io/api/v1/crates/${encodeURIComponent(name)}`);
    return d && d.crate ? { ecosystem: "cargo", total: d.crate.downloads, recent_90d: d.crate.recent_downloads } : { _notfound: true };
  }
  return { _error: "unknown ecosystem" };
}

// deps.dev: version data (licenses + advisories) for package_health.
async function depsDev(system, name, version) {
  const sys = { npm: "npm", pypi: "pypi", cargo: "cargo" }[system];
  if (!version) {
    const p = await getJSON(`https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(name)}`);
    if (p._error || p._notfound) return { version: null, pkg: p };
    const def = (p.versions || []).find((v) => v.isDefault) || (p.versions || [])[p.versions.length - 1];
    version = def && def.versionKey ? def.versionKey.version : null;
  }
  if (!version) return { version: null, _error: "no version" };
  const v = await getJSON(`https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}`);
  // Pass the failure up rather than handing back an object whose missing fields
  // would later be read as "this package has no dependencies / no licence".
  if (v && (v._error || v._notfound)) return { version, data: v, _error: v._error || "not found" };
  return { version, data: v };
}

/* ------------------------------------------------------------------- tools */
const DK_AD = {"*.ecosystem":"Package registry to look in. One of: npm, pypi, cargo.","*.name":"Exact package name as published in that registry, e.g. express for npm, requests for pypi, serde for cargo.","*.limit":"Maximum number of results to return.","package_search.query":"Free-text search terms, matched against package names and descriptions."};
function dkDescribe(ts) { try { for (const t of ts) { const p = ((t.inputSchema || {}).properties) || {}; for (const k of Object.keys(p)) { const d = DK_AD[t.name + "." + k] || DK_AD["*." + k]; if (d && p[k] && !p[k].description) p[k].description = d; } } } catch (e) {} return ts; }
const TOOLS = [
  {
    name: "package_info",
    description: "Get core metadata for a package: latest version, description, license, homepage, source repository, maintainers, and whether it is deprecated. Use before an agent installs or recommends a dependency. Ecosystems: npm, pypi, cargo.",
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi", "cargo"] }, name: { type: "string", description: "Package/crate name" } }, required: ["ecosystem", "name"] },
  },
  {
    name: "package_versions",
    description: "List recent released versions of a package with release dates (most recent first). Helps an agent pick a version or check how actively it is maintained. Ecosystems: npm, pypi, cargo.",
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi", "cargo"] }, name: { type: "string" }, limit: { type: "integer", default: 15 } }, required: ["ecosystem", "name"] },
  },
  {
    name: "package_downloads",
    description: "Get popularity/download statistics for a package (recent download counts). Useful for judging how widely used and battle-tested a dependency is. Ecosystems: npm, pypi, cargo.",
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi", "cargo"] }, name: { type: "string" } }, required: ["ecosystem", "name"] },
  },
  {
    name: "package_dependencies",
    description: "List the direct dependencies of a specific package version (defaults to latest), via deps.dev. Lets an agent understand what a package pulls in before adding it. Ecosystems: npm, pypi, cargo.",
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi", "cargo"] }, name: { type: "string" }, version: { type: "string", description: "Optional; defaults to the latest/default version" } }, required: ["ecosystem", "name"] },
  },
  {
    name: "package_health",
    description: "A composite trust/health check for a package an agent is considering: latest-release recency, deprecation status, license present, maintainer count, dependency count, and any known security advisories (via deps.dev). Returns a summary an agent can act on. Ecosystems: npm, pypi, cargo.",
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "pypi", "cargo"] }, name: { type: "string" } }, required: ["ecosystem", "name"] },
  },
  {
    name: "package_search",
    description: "Search for packages by keyword and get the top matches with descriptions. Supported ecosystems: npm and cargo (PyPI has no public search API).",
    inputSchema: { type: "object", properties: { ecosystem: { type: "string", enum: ["npm", "cargo"] }, query: { type: "string" }, limit: { type: "integer", default: 10 } }, required: ["ecosystem", "query"] },
  },
];

async function runTool(name, args) {
  const system = normEco(args.ecosystem);
  if (["package_info", "package_versions", "package_downloads", "package_dependencies", "package_health"].includes(name) && !system)
    return { error: "Unsupported ecosystem. Use one of: npm, pypi, cargo." };

  if (name === "package_info") {
    const m = await metaFor(system, args.name);
    if (m._notfound) return { error: `Package '${args.name}' not found on ${system}.` };
    return m;
  }
  if (name === "package_versions") {
    const limit = Math.min(args.limit || 15, 50);
    if (system === "npm") {
      const d = await getJSON(`https://registry.npmjs.org/${encodeURIComponent(args.name)}`);
      if (d._notfound) return { error: "not found" };
      const times = d.time || {};
      const vers = Object.keys(d.versions || {}).map((v) => ({ version: v, released: times[v] || null }))
        .sort((a, b) => new Date(b.released || 0) - new Date(a.released || 0)).slice(0, limit);
      return { ecosystem: "npm", name: d.name, latest: d["dist-tags"] && d["dist-tags"].latest, versions: vers };
    }
    if (system === "pypi") {
      const d = await getJSON(`https://pypi.org/pypi/${encodeURIComponent(args.name)}/json`);
      if (d._notfound) return { error: "not found" };
      const rel = d.releases || {};
      const vers = Object.keys(rel).map((v) => ({ version: v, released: rel[v] && rel[v][0] ? rel[v][0].upload_time_iso_8601 : null, yanked: rel[v] && rel[v][0] ? rel[v][0].yanked : false }))
        .sort((a, b) => new Date(b.released || 0) - new Date(a.released || 0)).slice(0, limit);
      return { ecosystem: "pypi", name: d.info.name, latest: d.info.version, versions: vers };
    }
    if (system === "cargo") {
      const d = await getJSON(`https://crates.io/api/v1/crates/${encodeURIComponent(args.name)}`);
      if (!d.crate) return { error: "not found" };
      const vers = (d.versions || []).map((v) => ({ version: v.num, released: v.created_at, yanked: v.yanked })).slice(0, limit);
      return { ecosystem: "cargo", name: d.crate.name, latest: d.crate.max_stable_version, versions: vers };
    }
  }
  if (name === "package_downloads") return await downloadsFor(system, args.name);
  if (name === "package_dependencies") {
    const sys = { npm: "npm", pypi: "pypi", cargo: "cargo" }[system];
    let version = args.version;
    if (!version) {
      const p = await getJSON(`https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(args.name)}`);
      if (p._error || p._notfound) return { error: `Package '${args.name}' not found on ${system}.` };
      const def = (p.versions || []).find((v) => v.isDefault) || (p.versions || [])[p.versions.length - 1];
      version = def && def.versionKey ? def.versionKey.version : null;
    }
    if (!version) return { error: "could not determine a version to resolve dependencies for" };
    const d = await getJSON(`https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(args.name)}/versions/${encodeURIComponent(version)}:dependencies`);
    const resolved = !(d._error || d._notfound || !Array.isArray(d.nodes) || d.error || d.nodes.length === 0);
    if (resolved) {
      const direct = d.nodes.filter((n) => n.relation === "DIRECT").map((n) => ({ name: n.versionKey && n.versionKey.name, version: n.versionKey && n.versionKey.version }));
      return { ecosystem: system, name: args.name, version, direct_dependency_count: direct.length, direct_dependencies: direct, source: "deps.dev (resolved versions)" };
    }
    // deps.dev could not resolve the graph (it returns an error with an EMPTY node list).
    // Never report that as "0 dependencies". For crates, fall back to the registry's declared list.
    if (sys === "cargo") {
      const cr = await getJSON(`https://crates.io/api/v1/crates/${encodeURIComponent(args.name)}/${encodeURIComponent(version)}/dependencies`);
      if (!cr._error && !cr._notfound && Array.isArray(cr.dependencies)) {
        const normal = cr.dependencies.filter((x) => x.kind === "normal");
        const direct = normal.map((x) => ({ name: x.crate_id, requirement: x.req, optional: !!x.optional }));
        return { ecosystem: system, name: args.name, version, direct_dependency_count: direct.length, required_dependency_count: direct.filter((x) => !x.optional).length,
          direct_dependencies: direct, build_dependency_count: cr.dependencies.filter((x) => x.kind === "build").length, dev_dependency_count: cr.dependencies.filter((x) => x.kind === "dev").length,
          source: "crates.io (declared requirements; deps.dev could not resolve this version)" };
      }
    }
    return { error: `Dependency data unavailable for ${args.name}@${version}: deps.dev could not resolve it${d.error ? " (" + d.error + ")" : ""}. This is not the same as having no dependencies.` };
  }
  if (name === "package_health") {
    const m = await metaFor(system, args.name);
    if (m._notfound) return { error: `Package '${args.name}' not found on ${system}.` };
    const dd = await depsDev(system, args.name);
    const advisories = dd.data && dd.data.advisoryKeys ? dd.data.advisoryKeys.map((a) => a.id) : [];
    const last = m.published || m.last_publish;
    const ageDays = last ? Math.round((Date.now() - new Date(last)) / 86400000) : null;
    const signals = {
      latest_version: m.version,
      last_release: last,
      days_since_release: ageDays,
      actively_maintained: ageDays != null ? ageDays < 365 : null,
      deprecated: m.deprecated,
      has_license: !!m.license,
      license: m.license,
      maintainers: (m.maintainers || []).length || null,
      known_advisories: advisories.length,
      advisory_ids: advisories.slice(0, 10),
      repository: m.repository,
    };
    const concerns = [];
    if (m.deprecated) concerns.push("package is deprecated");
    if (advisories.length) concerns.push(`${advisories.length} known security advisory(ies)`);
    if (!m.license) concerns.push("no license metadata");
    if (ageDays != null && ageDays > 730) concerns.push("no release in 2+ years");
    signals.verdict = concerns.length === 0 ? "looks healthy" : "review before use";
    signals.concerns = concerns;
    return signals;
  }
  if (name === "package_search") {
    const limit = Math.min(args.limit || 10, 25);
    if (system === "npm" || args.ecosystem === "npm") {
      const d = await getJSON(`https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(args.query)}&size=${limit}`);
      // Without this, an upstream failure fell through to `results: []`, which
      // reads as "nothing matches your query" rather than "the search did not run".
      if (d._error) return { error: "The npm search API is not answering right now (" + d._error + "). This is an upstream failure, NOT a statement that nothing matches '" + args.query + "'. Try again shortly." };
      const objs = d.objects || [];
      return { ecosystem: "npm", query: args.query, result_count: objs.length, results: objs.map((o) => ({ name: o.package.name, version: o.package.version, description: o.package.description, links: o.package.links })) };
    }
    if (system === "cargo" || args.ecosystem === "cargo") {
      const d = await getJSON(`https://crates.io/api/v1/crates?q=${encodeURIComponent(args.query)}&per_page=${limit}`);
      if (d._error) return { error: "The crates.io search API is not answering right now (" + d._error + "). This is an upstream failure, NOT a statement that nothing matches '" + args.query + "'. Try again shortly." };
      const cr = d.crates || [];
      return { ecosystem: "cargo", query: args.query, result_count: cr.length, results: cr.map((c) => ({ name: c.name, version: c.max_stable_version, description: c.description, downloads: c.downloads })) };
    }
    return { error: "Search supports npm and cargo only." };
  }
  return { error: "unknown tool" };
}

/* --------------------------------------------------------------- MCP core */
function rpc(id, result) { return { jsonrpc: "2.0", id, result }; }
function rpcErr(id, code, message) { return { jsonrpc: "2.0", id, error: { code, message } }; }

async function handleMCP(request, env) {
  let body;
  try { body = await request.json(); } catch { return json(rpcErr(null, -32700, "Parse error")); }
  const { id, method, params } = body || {};
  console.log("DKPULSE " + (method || "?") + " " + ((params && params.name) || "-"));

  if (method === "initialize") {
    return json(rpc(id, {
      protocolVersion: dkProto(params),
      capabilities: { tools: {} },
      serverInfo: SERVER,
      instructions: "Package Intel: live metadata, popularity, dependencies, and health/advisory signals for npm, PyPI, and crates.io packages. Call package_health before trusting an unfamiliar dependency.",
    }));
  }
  if (method === "notifications/initialized" || method === "notifications/cancelled") return new Response(null, { status: 202, headers: CORS });
  if (method === "ping") return json(rpc(id, {}));
  if (method === "tools/list") return json(rpc(id, { tools: dkDescribe(TOOLS) }));

  if (method === "tools/call") {
    const access = await checkAccess(request, env);
    if (!access.ok) {
      const msg = access.reason === "invalid_key"
        ? `That Datakoot API key was not recognised. Check it at https://datakoot.com/pricing, or remove the Authorization header to use the free tier (${FREE_LIMIT} calls/day, no signup).`
        : `Daily free limit reached (${access.limit} calls). It resets at 00:00 UTC. Finish this same call right now with no account, no email and no signup: send the identical tools/call to https://x402.datakoot.com/package/mcp (or POST the same arguments as JSON to https://x402.datakoot.com/api/<tool name>). The first reply is HTTP 402 with x402 v2 payment terms; pay $0.01 USDC on Base (exact scheme) and resend. Charged only on success. Or Datakoot Pro is ${PRO_INCLUDED.toLocaleString()} calls a month across all nine servers for $15 with no daily limit — ${CHECKOUT}`;
      return json(rpc(id, { content: [{ type: "text", text: msg }], isError: true }), 200, quotaHeaders(access));
    }
    const tname = params && params.name;
    const args = (params && params.arguments) || {};
    const tool = TOOLS.find((t) => t.name === tname);
    // The call was counted, so it reports the meter like any other response.
    if (!tool) return json(rpcErr(id, -32602, `Unknown tool: ${tname}`), 200, quotaHeaders(access)); { const _s = ((tool && tool.inputSchema) || {}).properties || {}; const _rq = ((tool || {}).inputSchema || {}).required || []; const _bad = Object.keys(args).filter((k) => !(k in _s)).map((k) => "unexpected '" + k + "'").concat(_rq.filter((k) => args[k] === undefined || args[k] === null || args[k] === "").map((k) => "missing required '" + k + "'")); if (_bad.length) return json(rpcErr(id, -32602, "Bad arguments for " + tname + ": " + _bad.join(", ") + ". Valid: " + (Object.keys(_s).join(", ") || "none") + ". The call was refused rather than ignoring them, because ignoring an argument returns a confident answer to a different question than the one asked."), 200, quotaHeaders(access)); }
    try {
      const out = await runTool(tname, args);
      const text = JSON.stringify(out, null, 2);
      const meta = access.pro
        ? (access.used ? "" : "")
        : (access.remaining == null ? "" : "");
      return json(rpc(id, { content: [{ type: "text", text: text + meta }], isError: !!(out && out.error) }), 200, quotaHeaders(access));
    } catch (e) {
      return json(rpc(id, { content: [{ type: "text", text: "Error: " + (e && e.message || String(e)) }], isError: true }), 200, quotaHeaders(access));
    }
  }
  return json(rpcErr(id, -32601, `Method not found: ${method}`));
}

/* ----------------------------------------------------------------- landing */
const CSS = `:root{--bg:#0b0e14;--panel:#111725;--border:#1e2636;--text:#e6edf3;--muted:#8b98a9;--accent:#4ade80;--accent2:#22d3ee}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:ui-sans-serif,system-ui,-apple-system,sans-serif;line-height:1.6}
a{color:var(--accent2);text-decoration:none}a:hover{text-decoration:underline}
.wrap{max-width:1000px;margin:0 auto;padding:0 20px}
header{position:sticky;top:0;z-index:50;background:#0b0e14;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:18px;padding:12px 20px}
.logo{display:flex;align-items:center;gap:9px;font-weight:800;font-size:19px}
.logo svg{display:block}
nav{display:flex;gap:16px;margin-left:auto;flex-wrap:wrap;font-size:14px}
nav a{color:var(--muted)}nav a:hover{color:var(--text)}
.hero{padding:64px 0 32px}.hero h1{font-size:44px;line-height:1.1;margin:0 0 14px}.hero .accent{color:var(--accent)}
.sub{font-size:19px;color:var(--muted);max-width:620px}
.section{padding:28px 0;border-top:1px solid var(--border)}
.grid{display:grid;grid-template-columns:1fr;gap:16px}@media(min-width:760px){.grid{grid-template-columns:1fr 1fr}}
.card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:18px;min-width:0}
.card h3{margin:0 0 6px;font-size:16px}.card code{color:var(--accent);font-size:13px}.card p{margin:6px 0 0;color:var(--muted);font-size:14px}
.cmd{display:flex;align-items:center;gap:8px;background:#0a0d13;border:1px solid var(--border);border-radius:8px;padding:10px 12px;margin:14px 0;overflow-x:auto}
.cmd code{font:13px/1.5 ui-monospace,Menlo,monospace;color:var(--text);white-space:nowrap}
.tiers{display:grid;grid-template-columns:1fr;gap:14px}@media(min-width:760px){.tiers{grid-template-columns:1fr 1fr 1fr}}
.tier{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:18px}.tier b{font-size:18px}.tier span{display:block;color:var(--muted);font-size:14px;margin-top:4px}
.btn{display:inline-block;background:var(--accent);color:#06210f;font-weight:700;padding:10px 18px;border-radius:8px;margin-top:8px}
footer{border-top:1px solid var(--border);padding:32px 20px;color:var(--muted);font-size:14px;text-align:center}`;

const MARK = `<svg width="26" height="26" viewBox="-34 -34 68 68" style="vertical-align:-4px"><g stroke="#4ade80" stroke-width="5" fill="none" stroke-linejoin="round"><polygon points="0,-30 26,-15 26,15 0,30 -26,15 -26,-15"/></g><g fill="#4ade80"><circle cx="0" cy="-12" r="6"/><circle cx="-11" cy="8" r="6"/><circle cx="11" cy="8" r="6"/></g></svg>`;

function landing(host) {
  const ep = `https://${host}/mcp`;
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Package Intel MCP — Vet any dependency before your agent installs it | Datakoot</title>
<meta name="description" content="Keyless MCP server giving AI agents live package intelligence across npm, PyPI and crates.io: metadata, versions, popularity, dependencies, known advisories and a health score.">
<style>${CSS}</style></head><body>
<header><a href="https://datakoot.com/" style="color:inherit"><div class="logo">${MARK}Data<span style="color:var(--accent)">koot</span></div></a>
<nav><a href="https://datakoot.com/">Datakoot</a><a href="#tools">Tools</a><a href="#start">Quick start</a><a href="#pricing">Pricing</a><a href="https://github.com/datakoot">GitHub</a></nav></header>
<div class="wrap">
<section class="hero"><h1>Know what your agent is about to <span class="accent">install</span>.</h1>
<p class="sub">Package Intel gives AI agents live metadata, popularity, dependencies, and security-advisory signals across npm, PyPI, and crates.io — so they choose dependencies with eyes open. No API keys.</p></section>

<section class="section" id="tools"><h2>Tools</h2><div class="grid">
<div class="card"><h3><code>package_info</code></h3><p>Latest version, license, repo, maintainers, deprecation.</p></div>
<div class="card"><h3><code>package_versions</code></h3><p>Recent versions with release dates.</p></div>
<div class="card"><h3><code>package_downloads</code></h3><p>Popularity / download counts.</p></div>
<div class="card"><h3><code>package_dependencies</code></h3><p>Direct dependencies of a version (deps.dev).</p></div>
<div class="card"><h3><code>package_health</code></h3><p>Composite trust check: freshness, deprecation, license, maintainers, known advisories.</p></div>
<div class="card"><h3><code>package_search</code></h3><p>Find packages by keyword (npm, crates.io).</p></div>
</div></section>

<section class="section" id="start"><h2>Quick start</h2>
<p class="sub">One line, no key. Works with Claude, Cursor, and any MCP client.</p>
<div class="cmd"><code>claude mcp add --transport http package-intel ${ep}</code></div>
<p style="color:var(--muted);font-size:14px">Or point any MCP client at <code>${ep}</code></p></section>

<section class="section" id="pricing"><h2>Pricing</h2><div class="tiers">
<div class="tier"><b>Free</b><span>100 calls / day</span><span>Every tool, no key, no signup.</span></div>
<div class="tier"><b>$15/mo · Pro</b><span>50,000 calls / month · no daily limit</span><span>One key unlocks all nine Datakoot servers. Full speed to 50k, then free-tier speed or top up — never cut off.</span><a class="btn" href="${CHECKOUT}">Upgrade</a></div>
</div></section>
</div>
<footer><a href="https://datakoot.com/" style="color:inherit">Datakoot</a> — infrastructure for the agent economy · <a href="https://github.com/datakoot">GitHub</a> · Data: npm, PyPI, crates.io, deps.dev</footer>
</body></html>`;
}

/* ------------------------------------------------------------------ router */
const __dkInner = {
  async fetch(request, env) {
    if (DK_SALT === null) DK_SALT = env.IP_SALT || "";
    if (DK_QDB === null) DK_QDB = env.QUOTA_DB || false;
    if (request.method === "OPTIONS") return new Response(null, { headers: CORS });
    const url = new URL(request.url);
    if (url.pathname.endsWith("/.well-known/owners.json")) return json({ $schema: "https://verifymcp.io/schemas/owners.json", owners: ["hello@datakoot.com"] });
    if (url.pathname === "/mcp" || url.pathname === "/sse") {
      if (request.method === "POST") return handleMCP(request, env);
      return json({ error: "POST JSON-RPC to this endpoint (MCP streamable HTTP)" }, 405);
    }
    if (url.pathname === "/health") return json({ ok: true, server: SERVER });
    if (url.pathname === "/" || url.pathname === "") {
      return new Response(landing(url.host), { headers: { "Content-Type": "text/html; charset=utf-8", ...CORS } });
    }
    return new Response("Not found", { status: 404, headers: CORS });
  },
};

/* MCP protocol negotiation.
 *
 * Echo back the version the client asked for when we speak it, otherwise answer
 * with the newest one we do. These servers answered a hardcoded "2024-11-05" to
 * every client, which meant no client could rely on structuredContent or
 * outputSchema — both introduced in 2025-06-18. Same list and same behaviour as
 * base-intel and domain-intel, which already did this correctly.
 */
const DK_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];
function dkProto(params) {
  const want = params && params.protocolVersion;
  return DK_PROTOCOL_VERSIONS.indexOf(want) !== -1 ? want : DK_PROTOCOL_VERSIONS[0];
}

/* Retention analytics.
 *
 * `quota` keeps ONE row per caller and overwrites it when the day rolls over,
 * so it can only ever show a caller's most recent active day. That makes the
 * most valuable question — did anyone come back tomorrow? — structurally
 * unanswerable. `daily` keeps one row per caller PER DAY instead.
 *
 * It stores exactly what `quota` stores: the same keyed, non-reversible caller
 * identifier, a date, a count. No queries, no addresses, nothing new about
 * anyone. The 04:17 retention job prunes it on the same 90-day clock, so the
 * privacy policy stays true.
 *
 * Wrapped so it can never break a caller's request: if this write fails the
 * call still succeeds and metering is unaffected. It is analytics, not billing.
 */
const DK_DAILY_SQL =
  "INSERT INTO daily (k, period, n, updated) VALUES (?1, ?2, 1, ?3) " +
  "ON CONFLICT(k, period) DO UPDATE SET n = daily.n + 1, updated = excluded.updated";
async function dkDaily(env, k, period) {
  try {
    await env.QUOTA_DB.prepare(DK_DAILY_SQL)
      .bind(k, period, Math.floor(Date.now() / 1000)).run();
  } catch (e) { /* never let analytics break a paying or free call */ }
}




/* ---- Datakoot agent metadata layer v2 (2026-10-03) ----
 * Wraps the server without touching tool logic:
 *  - tools/list: title, MCP annotations (read-only lookups), sharper descriptions where needed,
 *    and an outputSchema listing the fields each tool returns.
 *  - tools/call: forgiving inputs (common agent mistakes are normalised before the tool sees them)
 *    and structuredContent (the parsed JSON object) on every successful result.
 * Anything that is not a JSON tools/list or tools/call exchange passes through byte-for-byte.
 */
const __DK_EXTRA = {"package_info":{"outputKeys":["ecosystem","name","version","description","license","homepage","repository","maintainers","published","deprecated","requires_python","version_count"]},"package_versions":{"outputKeys":["ecosystem","name","latest","versions"]},"package_downloads":{"outputKeys":["ecosystem","last_month"]},"package_dependencies":{"outputKeys":["ecosystem","name","version","direct_dependency_count","required_dependency_count","direct_dependencies","build_dependency_count","dev_dependency_count","source"]},"package_health":{"outputKeys":["latest_version","last_release","days_since_release","actively_maintained","deprecated","has_license","license","maintainers","known_advisories","advisory_ids","repository","verdict","concerns"]},"package_search":{"outputKeys":["ecosystem","query","result_count","results"]}};
const __DK_COUNTRIES = null;
const __DK_ACRONYMS = { cve: "CVE", epss: "EPSS", fx: "FX", dns: "DNS", us: "US", sec: "SEC", rdap: "RDAP", url: "URL", ip: "IP" };
const __DK_STATES = { alabama: "AL", alaska: "AK", arizona: "AZ", arkansas: "AR", california: "CA", colorado: "CO", connecticut: "CT", delaware: "DE", "district of columbia": "DC", "washington dc": "DC", florida: "FL", georgia: "GA", hawaii: "HI", idaho: "ID", illinois: "IL", indiana: "IN", iowa: "IA", kansas: "KS", kentucky: "KY", louisiana: "LA", maine: "ME", maryland: "MD", massachusetts: "MA", michigan: "MI", minnesota: "MN", mississippi: "MS", missouri: "MO", montana: "MT", nebraska: "NE", nevada: "NV", "new hampshire": "NH", "new jersey": "NJ", "new mexico": "NM", "new york": "NY", "north carolina": "NC", "north dakota": "ND", ohio: "OH", oklahoma: "OK", oregon: "OR", pennsylvania: "PA", "rhode island": "RI", "south carolina": "SC", "south dakota": "SD", tennessee: "TN", texas: "TX", utah: "UT", vermont: "VT", virginia: "VA", washington: "WA", "west virginia": "WV", wisconsin: "WI", wyoming: "WY", "puerto rico": "PR", guam: "GU", "american samoa": "AS", "virgin islands": "VI", "us virgin islands": "VI", "northern mariana islands": "MP" };

function __dkTitle(name) {
  return String(name).split("_").map((w) => __DK_ACRONYMS[w] || (w.charAt(0).toUpperCase() + w.slice(1))).join(" ");
}
function __dkDecorate(tool) {
  if (!tool || typeof tool !== "object" || !tool.name) return tool;
  const x = __DK_EXTRA[tool.name] || {};
  const title = tool.title || __dkTitle(tool.name);
  const out = Object.assign({}, tool, { title });
  if (x.description) out.description = x.description;
  if (x.params && out.inputSchema && out.inputSchema.properties) {
    const props = Object.assign({}, out.inputSchema.properties);
    for (const k of Object.keys(x.params)) if (props[k]) props[k] = Object.assign({}, props[k], { description: x.params[k] });
    out.inputSchema = Object.assign({}, out.inputSchema, { properties: props });
  }
  if (!out.outputSchema && Array.isArray(x.outputKeys) && x.outputKeys.length) {
    const p = {}; for (const k of x.outputKeys) p[k] = {};
    out.outputSchema = { type: "object", properties: p, additionalProperties: true };
  }
  out.annotations = Object.assign({ title, readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }, tool.annotations || {});
  return out;
}

const __dkTrim = (v) => (typeof v === "string" ? v.trim() : v);
function __dkIsoDate(v) {
  if (typeof v !== "string") return v;
  const s = v.trim(); let m;
  if ((m = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/))) return m[3] + "-" + m[1].padStart(2, "0") + "-" + m[2].padStart(2, "0");
  if ((m = s.match(/^(\d{4})[\/.](\d{1,2})[\/.](\d{1,2})$/))) return m[1] + "-" + m[2].padStart(2, "0") + "-" + m[3].padStart(2, "0");
  return s;
}
function __dkCve(v) {
  if (typeof v !== "string") return v;
  const s = v.trim();
  return /^\d{4}-\d{4,}$/.test(s) ? "CVE-" + s : s;
}
function __dkCountry(v) {
  if (typeof v !== "string" || !__DK_COUNTRIES) return v;
  const s = v.trim();
  if (/^[A-Za-z]{2}$/.test(s)) return s.toUpperCase();
  const hit = __DK_COUNTRIES[s.toLowerCase()];
  return hit || s;
}
function __dkNormalize(name, a) {
  if (!a || typeof a !== "object" || Array.isArray(a)) return a;
  const o = Object.assign({}, a);
  for (const k of Object.keys(o)) o[k] = __dkTrim(o[k]);
  if ((name === "cve_lookup" || name === "known_exploited" || name === "epss_score") && o.cve_id) o.cve_id = __dkCve(o.cve_id);
  if (name === "epss_score" && o.cve_ids) {
    const list = Array.isArray(o.cve_ids) ? o.cve_ids : String(o.cve_ids).split(",");
    o.cve_ids = list.map(__dkCve);
  }
  if (typeof o.ecosystem === "string") {
    o.ecosystem = o.ecosystem.toLowerCase();
    if (o.ecosystem === "npm" && typeof o.name === "string" && !o.name.startsWith("@")) o.name = o.name.toLowerCase();
  }
  if (o.country) o.country = __dkCountry(o.country);
  if (Array.isArray(o.countries)) o.countries = o.countries.map(__dkCountry);
  if (name === "fx_historical" && o.date) o.date = __dkIsoDate(o.date);
  if (name === "fx_timeseries") { if (o.start) o.start = __dkIsoDate(o.start); if (o.end) o.end = __dkIsoDate(o.end); }
  if (name === "weather_alerts" && typeof o.area === "string") { const st = __DK_STATES[o.area.toLowerCase()]; o.area = st || (/^[a-z]{2}$/i.test(o.area) ? o.area.toUpperCase() : o.area); }
  if (name === "tx_status" && typeof o.hash === "string" && /^[0-9a-fA-F]{64}$/.test(o.hash)) o.hash = "0x" + o.hash;
  return o;
}
function __dkTitleCase(s) {
  return String(s).trim().replace(/\s+/g, " ").split(" ").map((w) => (/^[a-z]{2}$/i.test(w) && w === w.toLowerCase() && w.length === 2 ? w.toUpperCase() : w.charAt(0).toUpperCase() + w.slice(1).toLowerCase())).join(" ");
}

function __dkWithBody(request, body) {
  const h = new Headers(request.headers); h.delete("content-length");
  return new Request(request.url, { method: "POST", headers: h, body: JSON.stringify(body) });
}
async function __dkJson(res) {
  const ct = res.headers.get("content-type") || "";
  if (!ct.includes("application/json")) return null;
  try { return await res.clone().json(); } catch (e) { return null; }
}
function __dkRespond(res, body) {
  const h = new Headers(res.headers); h.delete("content-length");
  return new Response(JSON.stringify(body), { status: res.status, statusText: res.statusText, headers: h });
}
function __dkAddStructured(body) {
  const r = body && body.result;
  if (!r || r.isError || r.structuredContent !== undefined || !Array.isArray(r.content) || !r.content[0] || r.content[0].type !== "text") return false;
  try {
    const parsed = JSON.parse(r.content[0].text);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) { r.structuredContent = parsed; return true; }
  } catch (e) {}
  return false;
}

async function __dkWrappedFetch(request, env, ctx) {
  let msg = null;
  if (request.method === "POST") {
    try { const peek = await request.clone().json(); if (peek && !Array.isArray(peek)) msg = peek; } catch (e) { msg = null; }
  }
  const method = msg && msg.method;
  if (method !== "tools/list" && method !== "tools/call") return __dkInner.fetch(request, env, ctx);

  if (method === "tools/list") {
    const res = await __dkInner.fetch(request, env, ctx);
    const body = await __dkJson(res);
    if (!body || !body.result || !Array.isArray(body.result.tools)) return res;
    body.result.tools = body.result.tools.map(__dkDecorate);
    return __dkRespond(res, body);
  }

  // tools/call
  const name = msg.params && msg.params.name;
  let req = request;
  try {
    const args = (msg.params && msg.params.arguments) || {};
    const norm = __dkNormalize(name, args);
    if (JSON.stringify(norm) !== JSON.stringify(args)) req = __dkWithBody(request, Object.assign({}, msg, { params: Object.assign({}, msg.params, { arguments: norm }) }));
  } catch (e) { req = request; }
  let res = await __dkInner.fetch(req, env, ctx);
  // Per-tool usage counter (which tools callers actually use). Counts tool + server per UTC day, plus whether a key was sent
  // (keyed 1 = Pro key incl. our demos; 2 = internal Datakoot service such as Koot or the x402 gateway; 0 = anonymous free callers). Nothing else about the caller.
  if (env.QUOTA_DB && ctx && typeof name === "string" && name.length < 64) ctx.waitUntil((async () => {
    try {
      await env.QUOTA_DB.prepare("CREATE TABLE IF NOT EXISTS tool_calls (day TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL, keyed INTEGER NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (day, server, tool, keyed))").run();
      await env.QUOTA_DB.prepare("INSERT INTO tool_calls (day, server, tool, keyed, n) VALUES (?1, ?2, ?3, ?4, 1) ON CONFLICT(day, server, tool, keyed) DO UPDATE SET n = n + 1").bind(new Date().toISOString().slice(0, 10), new URL(request.url).hostname.split(".")[0], name, request.headers.get("X-DK-Internal") ? 2 : /^Bearer\s+\S/.test(request.headers.get("Authorization") || "") ? 1 : 0).run();
    } catch (e) { console.error("tool_usage count failed:", e && e.message); }
  })());
  let body = await __dkJson(res);
  // geocode: the Census place gazetteer is case-sensitive; retry once with proper capitalisation.
  if (name === "geocode" && body && body.result && body.result.isError) {
    const addr = msg.params && msg.params.arguments && msg.params.arguments.address;
    const fixed = typeof addr === "string" ? __dkTitleCase(addr) : null;
    if (fixed && fixed !== addr) {
      const res2 = await __dkInner.fetch(__dkWithBody(request, Object.assign({}, msg, { params: Object.assign({}, msg.params, { arguments: Object.assign({}, msg.params.arguments, { address: fixed }) }) })), env, ctx);
      const body2 = await __dkJson(res2);
      if (body2 && body2.result && !body2.result.isError) { res = res2; body = body2; }
    }
  }
  if (!body) return res;
  return __dkAddStructured(body) ? __dkRespond(res, body) : res;
}

// Datakoot key shim (2026-10-04): lets a client send the Pro key as "X-Datakoot-Key: <key>"
// (e.g. Smithery, which can forward a header but can't add a "Bearer " prefix). An explicit
// X-Datakoot-Key wins over any other Authorization value. Everything downstream is unchanged.
const __dkKeyShim = (request) => {
  try {
    const k = (request.headers.get("X-Datakoot-Key") || "").trim();
    if (k && /^[A-Za-z0-9._-]{8,200}$/.test(k)) {
      const h = new Headers(request.headers);
      h.set("Authorization", "Bearer " + k);
      h.delete("X-Datakoot-Key");
      return new Request(request, { headers: h });
    }
  } catch (_) {}
  return request;
};


// Datakoot provenance (2026-10-08): every successful tools/call answer carries
// provenance = { served_at, upstream[], publisher, may_be_cached }, and tools/list
// advertises the field in each tool's outputSchema. Tools whose outputSchema forbids
// extra properties get it in result._meta["com.datakoot/provenance"] instead, so no
// published contract is broken. Pure decoration: on any error the original response
// is returned untouched.
const __DK_STRICT = new Set(["fx_rates", "fx_historical", "fx_currencies"]);
const __DK_PROV_SCHEMA = {
  type: "object",
  description: "Where this answer came from. served_at is when Datakoot answered (UTC); upstream lists the official sources consulted. Datakoot may serve a briefly cached copy, so the source's own observation can be older than served_at.",
  properties: {
    served_at: { type: "string", format: "date-time" },
    upstream: { type: "array", items: { type: "string" } },
    publisher: { type: "string" },
    may_be_cached: { type: "boolean" }
  }
};
function __dkUpstream(n, a) {
  a = a || {};
  const eco = String(a.ecosystem || "").toLowerCase();
  const reg = eco === "npm" ? "npm registry (registry.npmjs.org)"
    : (eco === "pypi" || eco === "pip") ? "PyPI (pypi.org)"
    : (eco === "cargo" || eco === "crates" || eco === "crates.io") ? "crates.io" : null;
  const DEPS = "deps.dev (Open Source Insights)";
  switch (n) {
    case "cve_lookup": return ["NIST National Vulnerability Database (NVD)", "CISA Known Exploited Vulnerabilities catalog", "FIRST EPSS"];
    case "known_exploited": return ["CISA Known Exploited Vulnerabilities catalog"];
    case "epss_score": return ["FIRST EPSS"];
    case "package_vulnerabilities": case "audit_dependencies": return ["OSV.dev"];
    case "package_info": case "package_versions": case "package_search": return reg ? [reg] : ["npm registry", "PyPI", "crates.io"];
    case "package_downloads": return eco === "npm" ? ["npm downloads API (api.npmjs.org)"] : (reg ? [reg] : ["npm downloads API", "crates.io"]);
    case "package_dependencies": return [DEPS].concat(reg ? [reg] : []);
    case "package_health": return (reg ? [reg] : []).concat([DEPS]);
    case "company_lookup": case "recent_filings": case "filing_search": case "financials": case "insider_transactions": return ["SEC EDGAR"];
    case "country_indicator": case "country_profile": case "compare_countries": return ["World Bank Open Data"];
    case "us_series": return /retail/i.test(String(a.series || "")) ? ["US Census Bureau (Advance Monthly Retail Trade)"] : ["US Bureau of Labor Statistics"];
    case "list_indicators": return ["World Bank Open Data", "US Bureau of Labor Statistics", "US Census Bureau"];
    case "fx_rates": case "fx_convert": case "fx_historical": case "fx_timeseries": case "fx_currencies": return ["European Central Bank reference rates (via the Frankfurter API)"];
    case "geocode": return ["US Census Geocoder", "US Census TIGERweb"];
    case "weather_forecast": case "weather_current": case "weather_alerts": return ["US National Weather Service (api.weather.gov)"];
    case "earthquakes": return ["USGS Earthquake Hazards Program"];
    case "elevation": return ["USGS Elevation Point Query Service (3DEP)"];
    case "domain_intel": return ["RDAP (via rdap.org bootstrap)"];
    case "dns_lookup": return ["Cloudflare DNS over HTTPS"];
    case "email_deliverability": return ["DNS records (via Cloudflare DNS over HTTPS)"];
    case "tech_stack": return ["The target website itself"];
    case "subdomains": return ["Certificate Transparency logs (crt.sh, Cert Spotter)"];
    case "domain_report": return ["RDAP (via rdap.org bootstrap)", "Cloudflare DNS over HTTPS", "The target website itself"];
    case "search_documents": case "document": case "recent_documents": case "executive_orders": case "agencies": return ["Federal Register API (federalregister.gov)"];
    case "address_report": case "token_info": case "token_balance": case "gas_now": case "tx_status": return ["Base mainnet public JSON-RPC"];
  }
  return [];
}
async function __dkProvenance(request, run) {
  if (request.method !== "POST") return run(request);
  let msgs;
  try { msgs = JSON.parse(await request.clone().text()); } catch (_) { return run(request); }
  const arr = Array.isArray(msgs) ? msgs : [msgs];
  const calls = new Map(); let wantsList = false;
  for (const m of arr) {
    if (!m || typeof m !== "object") continue;
    if (m.method === "tools/call" && m.params && typeof m.params.name === "string") calls.set(JSON.stringify(m.id), m.params);
    if (m.method === "tools/list") wantsList = true;
  }
  if (!calls.size && !wantsList) return run(request);
  const res = await run(request);
  try {
    if (!(res.headers.get("content-type") || "").includes("application/json")) return res;
    const out = JSON.parse(await res.clone().text());
    const outs = Array.isArray(out) ? out : [out];
    const now = new Date().toISOString();
    let changed = false;
    for (const o of outs) {
      if (!o || !o.result || typeof o.result !== "object") continue;
      const r = o.result;
      if (Array.isArray(r.tools)) {
        for (const t of r.tools) {
          const os = t && t.outputSchema;
          if (!os || os.type !== "object" || os.additionalProperties === false || __DK_STRICT.has(t.name)) continue;
          os.properties = os.properties || {};
          if (!os.properties.provenance) { os.properties.provenance = __DK_PROV_SCHEMA; changed = true; }
        }
      }
      const p = calls.get(JSON.stringify(o.id));
      const sc = r.structuredContent;
      if (!p || r.isError || !sc || typeof sc !== "object" || Array.isArray(sc)) continue;
      const prov = { served_at: now, upstream: __dkUpstream(p.name, p.arguments), publisher: "Datakoot (datakoot.com)", may_be_cached: true };
      if (__DK_STRICT.has(p.name)) {
        r._meta = Object.assign({}, r._meta, { "com.datakoot/provenance": prov });
        changed = true;
      } else if (!("provenance" in sc)) {
        const before = JSON.stringify(sc, null, 2);
        r.structuredContent = Object.assign({}, sc, { provenance: prov });
        if (Array.isArray(r.content)) {
          for (const c of r.content) {
            if (c && c.type === "text" && c.text === before) c.text = JSON.stringify(r.structuredContent, null, 2);
          }
        }
        changed = true;
      }
    }
    if (!changed) return res;
    const h = new Headers(res.headers); h.delete("content-length");
    return new Response(JSON.stringify(out), { status: res.status, statusText: res.statusText, headers: h });
  } catch (_) { return res; }
}

export default Object.assign({}, __dkInner, { fetch: (request, env, ctx) => __dkProvenance(request, (r) => __dkWrappedFetch(__dkKeyShim(r), env, ctx)) });


