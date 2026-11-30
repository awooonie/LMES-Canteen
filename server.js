// Canteen Management System - Node.js server
// Storage: PostgreSQL when DATABASE_URL is set (deployment); a local data.json file otherwise (development).
const http = require("http"), fs = require("fs"), path = require("path"), crypto = require("crypto");
const PORT = process.env.PORT || 3000, PROD = !!process.env.DATABASE_URL;
// In production the PIN MUST come from the ADMIN_PIN environment variable (never commit it to GitHub).
const PIN = process.env.ADMIN_PIN || (PROD ? null : "LMESCanteen321");
if (!PIN) { console.error("ADMIN_PIN environment variable is required when DATABASE_URL is set."); process.exit(1); }
const PUB = path.join(__dirname, "public");
const DEF = { riceS: 10, ulamS: 40, riceR: 15, ulamR: 50, cutoff: "08:00" };
const GRADES = ["Kinder", ...Array.from({ length: 12 }, (_, i) => String(i + 1))];
let cfg = { ...DEF };

// ---------- storage ----------
function fileStore() {
  const F = path.join(__dirname, "data.json");
  let db = { config: DEF, menus: {}, orders: [] };
  try { db = { ...db, ...JSON.parse(fs.readFileSync(F, "utf8")) }; } catch {}
  const save = () => fs.writeFileSync(F, JSON.stringify(db, null, 2));
  return {
    async init() { return db.config; },
    async setConfig(c) { db.config = c; save(); },
    async getMenu(d) { return db.menus[d] || []; },
    async setMenu(d, items) { db.menus[d] = items; save(); },
    async addOrder(o) { db.orders.push(o); save(); },
    async getOrder(id) { return db.orders.find(o => o.id === id); },
    async delOrder(id) { db.orders = db.orders.filter(o => o.id !== id); save(); },
    async byDate(d) { return db.orders.filter(o => o.date === d); },
    async byIds(ids) { return db.orders.filter(o => ids.includes(o.id)); },
  };
}
function pgStore() {
  const { Pool } = require("pg");
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === "disable" ? false : { rejectUnauthorized: false } });
  const q = (sql, p) => pool.query(sql, p);
  return {
    async init() {
      await q("create table if not exists kv(k text primary key, v jsonb not null)");
      await q("create table if not exists menus(day text primary key, items jsonb not null)");
      await q("create table if not exists orders(id text primary key, day text not null, data jsonb not null, at bigint)");
      await q("create index if not exists orders_day on orders(day)");
      return (await q("select v from kv where k='config'")).rows[0]?.v || null;
    },
    async setConfig(c) { await q("insert into kv values('config',$1) on conflict(k) do update set v=$1", [JSON.stringify(c)]); },
    async getMenu(d) { return (await q("select items from menus where day=$1", [d])).rows[0]?.items || []; },
    async setMenu(d, items) { await q("insert into menus values($1,$2) on conflict(day) do update set items=$2", [d, JSON.stringify(items)]); },
    async addOrder(o) { await q("insert into orders values($1,$2,$3,$4)", [o.id, o.date, JSON.stringify(o), o.at]); },
    async getOrder(id) { return (await q("select data from orders where id=$1", [id])).rows[0]?.data; },
    async delOrder(id) { await q("delete from orders where id=$1", [id]); },
    async byDate(d) { return (await q("select data from orders where day=$1 order by at", [d])).rows.map(r => r.data); },
    async byIds(ids) { return ids.length ? (await q("select data from orders where id=any($1)", [ids])).rows.map(r => r.data) : []; },
  };
}
const store = PROD ? pgStore() : fileStore();

// ---------- helpers ----------
const send = (r, c, o) => { r.writeHead(c, { "Content-Type": "application/json" }); r.end(JSON.stringify(o)); };
const body = req => new Promise(ok => { let s = ""; req.on("data", c => { s += c; if (s.length > 1e6) req.destroy(); }); req.on("end", () => { try { ok(JSON.parse(s || "{}")); } catch { ok({}); } }); });
const isDate = d => /^\d{4}-\d{2}-\d{2}$/.test(d || "");
// Cut-off = cutoff time ON the order date, in Philippine time (UTC+8, no daylight saving), whatever timezone the server runs in.
const deadline = d => { const [a, b, c] = d.split("-").map(Number), [h, m] = cfg.cutoff.split(":"); return new Date(Date.UTC(a, b - 1, c, +h - 8, +m)); };
const clean = (s, n) => String(s || "").trim().slice(0, n);
const num = v => (Number.isFinite(+v) && +v >= 0 ? +v : 0);
const hash = s => crypto.createHash("sha256").update(String(s)).digest();
const pinOk = p => crypto.timingSafeEqual(hash(p), hash(PIN));
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css" };

// ---------- PIN lockout: 5 wrong tries per IP = locked 15 min; 40 wrong tries overall = everyone locked 15 min ----------
const WINDOW = 15 * 60e3, fails = new Map(); let gFails = { n: 0, first: 0, until: 0 };
const ipOf = req => { const x = String(req.headers["x-forwarded-for"] || "").split(",").map(s => s.trim()).filter(Boolean); return x.length ? x[x.length - 1] : req.socket.remoteAddress; };
const lockMins = ip => { const now = Date.now(), f = fails.get(ip), t = Math.max(f?.until || 0, gFails.until); return t > now ? Math.ceil((t - now) / 60000) : 0; };
function recordFail(ip) {
  const now = Date.now();
  let f = fails.get(ip); if (!f || now - f.first > WINDOW) f = { n: 0, first: now, until: 0 };
  if (++f.n >= 5) f.until = now + WINDOW; fails.set(ip, f);
  if (!gFails.first || now - gFails.first > WINDOW) gFails = { n: 0, first: now, until: 0 };
  if (++gFails.n >= 40) gFails.until = now + WINDOW;
}

// ---------- server ----------
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://x"), p = u.pathname, m = req.method;
  if (!p.startsWith("/api/")) {
    const f = path.join(PUB, p === "/" ? "index.html" : p);
    if (!f.startsWith(PUB) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); return res.end("Not found"); }
    res.writeHead(200, { "Content-Type": MIME[path.extname(f)] || "application/octet-stream" });
    return fs.createReadStream(f).pipe(res);
  }
  const date = u.searchParams.get("date");
  try {
    // ---- public ----
    if (p === "/api/config" && m === "GET") return send(res, 200, cfg);
    if (p === "/api/menu" && m === "GET") return send(res, 200, isDate(date) ? await store.getMenu(date) : []);
    if (p === "/api/orders" && m === "POST") {
      const b = await body(req);
      const name = clean(b.name, 60), section = clean(b.section, 30), cust = b.cust === "regular" ? "regular" : "student";
      if (!name || !section || !GRADES.includes(b.grade) || !isDate(b.date)) return send(res, 400, { error: "Please fill in name, grade and section." });
      if (new Date() >= deadline(b.date)) return send(res, 403, { error: "Ordering for this date is closed." });
      const menu = await store.getMenu(b.date);
      const items = (Array.isArray(b.items) ? b.items : []).slice(0, 30).map(x => {
        const it = menu.find(i => i.id === x.id), qty = Math.floor(+x.qty);
        return it && qty > 0 && qty <= 20 ? { name: it.name, cat: it.cat, qty, price: cust === "student" ? it.ps : it.pr } : null;
      }).filter(Boolean);
      if (!items.length) return send(res, 400, { error: "Add at least one item." });
      const o = { id: crypto.randomUUID(), name, grade: b.grade, section, cust, date: b.date, items, total: items.reduce((s, i) => s + i.qty * i.price, 0), at: Date.now() };
      await store.addOrder(o); return send(res, 201, o);
    }
    if (p === "/api/mine" && m === "POST") { const b = await body(req); const ids = (Array.isArray(b.ids) ? b.ids : []).filter(x => typeof x === "string").slice(0, 100); return send(res, 200, await store.byIds(ids)); }
    let k = p.match(/^\/api\/orders\/([\w-]+)$/);
    if (k && m === "DELETE") {
      const o = await store.getOrder(k[1]);
      if (!o) return send(res, 404, { error: "Not found" });
      if (new Date() >= deadline(o.date)) return send(res, 403, { error: "Too late to cancel." });
      await store.delOrder(o.id); return send(res, 200, { ok: true });
    }
    // ---- admin (PIN + lockout) ----
    if (p.startsWith("/api/admin/")) {
      const ip = ipOf(req), mins = lockMins(ip);
      if (mins) return send(res, 429, { error: `Too many wrong attempts. Try again in ${mins} minute${mins > 1 ? "s" : ""}.` });
      const given = req.headers["x-admin-pin"];
      if (!given) return send(res, 401, { error: "PIN required" });
      if (!pinOk(given)) { recordFail(ip); return send(res, 401, { error: "Wrong PIN" }); }
      fails.delete(ip);
      if (p === "/api/admin/check") return send(res, 200, { ok: true });
      if (p === "/api/admin/orders" && m === "GET") return send(res, 200, isDate(date) ? await store.byDate(date) : []);
      k = p.match(/^\/api\/admin\/orders\/([\w-]+)$/);
      if (k && m === "DELETE") { await store.delOrder(k[1]); return send(res, 200, { ok: true }); }
      if (p === "/api/admin/menu" && m === "PUT") {
        const b = await body(req); if (!isDate(b.date)) return send(res, 400, { error: "Bad date" });
        const items = (Array.isArray(b.items) ? b.items : []).slice(0, 60).map(i => ({ id: clean(i.id, 30) || crypto.randomUUID(), name: clean(i.name, 60), cat: clean(i.cat, 10), ps: num(i.ps), pr: num(i.pr) })).filter(i => i.name);
        await store.setMenu(b.date, items); return send(res, 200, items);
      }
      if (p === "/api/admin/config" && m === "PUT") {
        const b = await body(req);
        cfg = { riceS: num(b.riceS), ulamS: num(b.ulamS), riceR: num(b.riceR), ulamR: num(b.ulamR), cutoff: /^\d{2}:\d{2}$/.test(b.cutoff) ? b.cutoff : "08:00" };
        await store.setConfig(cfg); return send(res, 200, cfg);
      }
    }
    send(res, 404, { error: "Not found" });
  } catch (e) { console.error(e); send(res, 500, { error: "Server error" }); }
});

store.init().then(c => { if (c) cfg = { ...DEF, ...c }; server.listen(PORT, () => console.log(`Canteen system running on port ${PORT} (${PROD ? "PostgreSQL" : "local data.json"})`)); })
  .catch(e => { console.error("Could not start storage:", e.message); process.exit(1); });
