// Netlify Function: login, match IDs, match storage (Netlify Blobs), live viewer.
// Users come from the SCORER_USERS environment variable, e.g.  scorer:MyPassword123,friend:AnotherPass456
// Sessions are signed with the SESSION_SECRET environment variable.
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

export const config = { path: "/api/*" };

const store = getStore({ name: "gully-scorer", consistency: "strong" });
const SECRET = process.env.SESSION_SECRET || "";
const USERS = Object.fromEntries((process.env.SCORER_USERS || "").split(",").map(s => s.trim()).filter(s => s.includes(":"))
  .map(s => { const i = s.indexOf(":"); return [s.slice(0, i).trim().toLowerCase(), s.slice(i + 1)]; }));

const ID_RE = /^[A-Z0-9]{5}-[A-Z0-9]{5}$/, AB = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
const h256 = s => crypto.createHash("sha256").update(s).digest();
const eq = (a, b) => crypto.timingSafeEqual(h256(a), h256(b));
const json = (o, code = 200, headers = {}) => new Response(JSON.stringify(o), { status: code, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers } });
const err = (code, m) => json({ error: m }, code);
const sign = p => crypto.createHmac("sha256", SECRET).update(p).digest("base64url");
const cookie = (v, age) => `sid=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${age}`;
const mkToken = u => { const p = Buffer.from(JSON.stringify({ u, exp: Date.now() + 30 * 864e5 })).toString("base64url"); return p + "." + sign(p); };
function userFrom(req) {
  const c = (req.headers.get("cookie") || "").split(";").map(s => s.trim()).find(s => s.startsWith("sid="));
  if (!c) return null;
  const [p, sig] = c.slice(4).split(".");
  if (!p || !sig) return null;
  try {
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(sign(p)))) return null;
    const d = JSON.parse(Buffer.from(p, "base64url").toString());
    return d.exp > Date.now() && USERS[d.u] !== undefined ? d.u : null;
  } catch { return null; }
}
const newId = async () => {
  for (;;) {
    const s = Array.from({ length: 10 }, () => AB[crypto.randomInt(AB.length)]).join("");
    const id = s.slice(0, 5) + "-" + s.slice(5);
    if (!(await store.get("match/" + id))) return id;
  }
};
const ov = b => `${Math.floor(b / 6)}.${b % 6}`;
const summary = (id, m) => {
  const s = m.state, c = s.innings[s.inn] || s.innings[0], n = s.cfg.names;
  return { id, title: `${n[0]} vs ${n[1]}`, status: s.done ? s.result : `${n[c.bat]} ${c.runs}/${c.wkts} (${ov(c.balls)} ov)`, updated: m.updated };
};
const validState = st => st && typeof st === "object" && st.cfg && Array.isArray(st.cfg.names) && Array.isArray(st.innings) && st.innings.length >= 1 && st.innings.length <= 2;
async function setIdx(user, id, sum) {
  const idx = (await store.get("idx/" + user, { type: "json" })) || {};
  if (sum) idx[id] = sum; else delete idx[id];
  await store.setJSON("idx/" + user, idx);
}

export default async (req, context) => {
  if (!SECRET || !Object.keys(USERS).length) return err(500, "Not configured: set SESSION_SECRET and SCORER_USERS in the Netlify environment variables, then redeploy.");
  const p = new URL(req.url).pathname, M = req.method;
  if (M !== "GET" && !/application\/json/.test(req.headers.get("content-type") || "")) return err(415, "JSON required");
  let body = {};
  if (M !== "GET") { try { const t = await req.text(); body = t ? JSON.parse(t) : {}; } catch { return err(400, "Bad JSON"); } }

  if (p === "/api/login" && M === "POST") {
    const fk = "fail/" + String(context.ip || "x").replace(/[^a-zA-Z0-9.:]/g, "_");
    const f = await store.get(fk, { type: "json" });
    if (f && f.n >= 8 && Date.now() - f.t < 9e5) return err(429, "Too many attempts. Try again in 15 minutes.");
    const name = String(body.username || "").trim().toLowerCase(), pw = String(body.password || "");
    const real = USERS[name];
    const ok = eq(pw, real ?? "\u0000no-such-user") && real !== undefined;
    if (!ok) {
      await store.setJSON(fk, !f || Date.now() - f.t >= 9e5 ? { n: 1, t: Date.now() } : { n: f.n + 1, t: f.t });
      return err(401, "Wrong username or password");
    }
    if (f) await store.delete(fk);
    return json({ user: name }, 200, { "Set-Cookie": cookie(mkToken(name), 30 * 86400) });
  }
  if (p === "/api/logout" && M === "POST") return json({ ok: true }, 200, { "Set-Cookie": cookie("", 0) });

  let m = p.match(/^\/api\/public\/([A-Za-z0-9-]+)$/);
  if (m && M === "GET") { // read-only live view for anyone with the match ID
    const id = m[1].toUpperCase(), mt = ID_RE.test(id) && await store.get("match/" + id, { type: "json" });
    if (!mt) return err(404, "Match not found");
    const { hist, ...state } = mt.state;
    return json({ id, state, updated: mt.updated });
  }

  const user = userFrom(req);
  if (p === "/api/me" && M === "GET") return user ? json({ user }) : err(401, "Not logged in");
  if (!user) return err(401, "Not logged in");

  if (p === "/api/matches" && M === "GET") {
    const idx = (await store.get("idx/" + user, { type: "json" })) || {};
    return json({ matches: Object.values(idx).sort((a, b) => b.updated - a.updated) });
  }
  if (p === "/api/matches" && M === "POST") {
    if (!validState(body.state)) return err(400, "Invalid match data");
    const id = await newId(); body.state.id = id;
    const rec = { owner: user, state: body.state, updated: Date.now() };
    await store.setJSON("match/" + id, rec); await setIdx(user, id, summary(id, rec));
    return json({ id }, 201);
  }
  m = p.match(/^\/api\/matches\/([A-Za-z0-9-]+)$/);
  if (m) {
    const id = m[1].toUpperCase(), mt = ID_RE.test(id) && await store.get("match/" + id, { type: "json" });
    if (!mt) return err(404, "Match not found");
    if (mt.owner !== user) return err(403, "This match belongs to another scorer");
    if (M === "GET") return json({ id, state: mt.state });
    if (M === "PUT") {
      if (!validState(body.state)) return err(400, "Invalid match data");
      if ((body.state.rev || 0) < (mt.state.rev || 0)) return err(409, "Match changed on another device");
      body.state.id = id;
      const rec = { owner: user, state: body.state, updated: Date.now() };
      await store.setJSON("match/" + id, rec); await setIdx(user, id, summary(id, rec));
      return json({ ok: true });
    }
    if (M === "DELETE") { await store.delete("match/" + id); await setIdx(user, id, null); return json({ ok: true }); }
  }
  return err(404, "Not found");
};
