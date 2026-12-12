// SayPoof: Cloudflare Worker + Durable Object (one per room) + R2 (encrypted files).
// The server never sees passwords, message text, file names or file contents.
// It only stores ciphertext and a SHA-256 hash of an auth token derived from the password.

import { DurableObject } from "cloudflare:workers";

const ID_RE = /^[A-Za-z0-9]{10}$/;
const TTLS = { "1h": 3600_000, "24h": 86_400_000, "7d": 604_800_000 };
const MAX_FILE = 100 * 1024 * 1024;          // plaintext limit shown to users
const MAX_CIPHER = MAX_FILE + 16;            // AES-GCM adds a 16-byte tag
const MAX_PART = 25 * 1024 * 1024;           // client sends 20 MB parts
const ROOM_CAP = 500 * 1024 * 1024;          // total encrypted bytes per room
const MAX_MSGS = 5000;
const MAX_JSON = 64 * 1024;
const FAIL_LIMIT = 5;
const FAIL_WINDOW = 10 * 60_000;
const LOOKUP_LIMIT = 10; // wrong passwords per IP per 10 minutes on the home page
const ITER_MIN = 100_000;
const ITER_MAX = 2_000_000;

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extra,
    },
  });
}

async function readJson(req) {
  const len = Number(req.headers.get("content-length") || 0);
  if (len > MAX_JSON) throw new HttpError(413, "too_large");
  const text = await req.text();
  if (text.length > MAX_JSON) throw new HttpError(413, "too_large");
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "bad_json");
  }
}

class HttpError extends Error {
  constructor(status, code, extra = {}) {
    super(code);
    this.status = status;
    this.extra = extra;
  }
}

function sameString(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  let diff = ea.length ^ eb.length;
  for (let i = 0; i < Math.max(ea.length, eb.length); i++) diff |= (ea[i] || 0) ^ (eb[i] || 0);
  return diff === 0;
}

async function sha256hex(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

const isB64 = (s, max) => typeof s === "string" && s.length > 0 && s.length <= max && /^[A-Za-z0-9+/=]+$/.test(s);

// ---------------------------------------------------------------------------
// Worker entry: serves the static site and routes /api/* to the right room.
// ---------------------------------------------------------------------------
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;
    if (!path.startsWith("/api/")) return env.ASSETS.fetch(req);

    try {
      if (path === "/api/config" && req.method === "GET") {
        return json({ needCode: !!env.CREATE_CODE, maxFile: MAX_FILE, ttls: Object.keys(TTLS) });
      }

      if (path === "/api/rooms" && req.method === "POST") {
        const body = await readJson(req);
        if (env.CREATE_CODE && !sameString(String(body.code || ""), env.CREATE_CODE)) {
          return json({ error: "bad_code" }, 403);
        }
        if (!ID_RE.test(body.id || "")) return json({ error: "bad_id" }, 400);
        const stub = env.ROOMS.get(env.ROOMS.idFromName(body.id));
        return stub.fetch(new Request(`https://room/${body.id}/init`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(body),
        }));
      }

      const m = path.match(/^\/api\/r\/([A-Za-z0-9]{10})(\/[a-z/0-9]*)$/);
      if (!m) return json({ error: "not_found" }, 404);
      const [, id, rest] = m;
      const stub = env.ROOMS.get(env.ROOMS.idFromName(id));

      // Opening a room by password: a wrong password points at a room that does not exist,
      // so wrong guesses are counted per IP in a small limiter object.
      if (rest === "/check" && req.method === "GET") {
        const ip = req.headers.get("CF-Connecting-IP") || "local";
        const lim = env.ROOMS.get(env.ROOMS.idFromName("limit:" + ip));
        const lh = { "X-IP": ip };
        const lr = await lim.fetch("https://room/limit/check", { headers: lh });
        if (lr.status === 429) return lr;
        const res = await stub.fetch(new Request(`https://room/${id}${rest}`, req));
        if (res.status === 404 || res.status === 401 || res.status === 410) {
          const mr = await lim.fetch("https://room/limit/miss", { method: "POST", headers: lh });
          const { left } = await mr.json();
          return json({ error: "not_found", left }, 404);
        }
        return res;
      }
      return stub.fetch(new Request(`https://room/${id}${rest}${url.search}`, req));
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, ...e.extra }, e.status);
      return json({ error: "server_error" }, 500);
    }
  },
};

// ---------------------------------------------------------------------------
// Room: one Durable Object per room. Holds metadata + encrypted messages in
// SQLite, and an alarm that wipes everything (including R2 files) on expiry.
// ---------------------------------------------------------------------------
export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.seen = new Map(); // clientId -> last poll time, for polling clients
    // Keep-alive pings are answered without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  ensureSchema() {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT);
      CREATE TABLE IF NOT EXISTS msgs (seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, kind TEXT, iv TEXT, ct TEXT, fkey TEXT, size INTEGER);
      CREATE TABLE IF NOT EXISTS uploads (uid TEXT PRIMARY KEY, fkey TEXT, size INTEGER, ts INTEGER);
      CREATE TABLE IF NOT EXISTS fails (ip TEXT PRIMARY KEY, n INTEGER, first INTEGER);
    `);
  }

  getMeta(k) {
    const rows = this.sql.exec("SELECT v FROM meta WHERE k = ?", k).toArray();
    return rows.length ? rows[0].v : null;
  }

  setMeta(k, v) {
    this.sql.exec("INSERT OR REPLACE INTO meta (k, v) VALUES (?, ?)", k, String(v));
  }

  async fetch(req) {
    try {
      this.ensureSchema();
      return await this.handle(req);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, ...e.extra }, e.status);
      return json({ error: "server_error" }, 500);
    }
  }

  async handle(req) {
    const url = new URL(req.url);
    const parts = url.pathname.split("/").filter(Boolean); // [id, ...route]
    const id = parts[0];
    const route = "/" + parts.slice(1).join("/");
    const method = req.method;

    if (id === "limit") {
      const ip = req.headers.get("X-IP") || "unknown";
      if (route === "/check") { this.checkLimit(ip, LOOKUP_LIMIT); return json({ ok: true }); }
      if (route === "/miss") return json({ left: this.recordFail(ip, LOOKUP_LIMIT) });
      return json({ error: "not_found" }, 404);
    }
    if (route === "/init" && method === "POST") return this.init(id, await readJson(req));

    const expires = Number(this.getMeta("expires") || 0);
    if (!expires) return json({ error: "not_found" }, 404);
    if (Date.now() >= expires) {
      await this.destroy();
      return json({ error: "expired" }, 410);
    }


    // WebSocket: the browser authenticates with its first message (browsers cannot set headers on WebSockets).
    if (route === "/ws" && method === "GET") {
      if ((req.headers.get("Upgrade") || "").toLowerCase() !== "websocket") return json({ error: "expected_websocket" }, 426);
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({ auth: false, ip: req.headers.get("CF-Connecting-IP") || "local" });
      return new Response(null, { status: 101, webSocket: client });
    }

    // Everything below needs the password-derived token.
    const ip = req.headers.get("CF-Connecting-IP") || "local";
    this.checkLimit(ip);
    if (!(await this.authorized(req))) {
      const left = this.recordFail(ip);
      return json({ error: "bad_password", left }, 401);
    }
    const cid = req.headers.get("X-Client") || "";
    if (cid && cid.length <= 40) {
      const isNew = !this.seen.has(cid);
      this.seen.set(cid, Date.now());
      if (isNew) this.broadcast({ type: "presence", online: this.online() });
    }

    if (route === "/check" && method === "GET") {
      this.sql.exec("DELETE FROM fails WHERE ip = ?", ip);
      return json({ ok: true, expires, name: this.getMeta("name") ? JSON.parse(this.getMeta("name")) : null });
    }
    if (route === "/messages" && method === "GET") return this.listMessages(url, expires);
    if (route === "/msg" && method === "POST") return this.postMessage(await readJson(req));
    if (route === "/upload/init" && method === "POST") return this.uploadInit(id, await readJson(req));
    if (route === "/upload/part" && method === "PUT") return this.uploadPart(url, req);
    if (route === "/upload/complete" && method === "POST") return this.uploadComplete(await readJson(req));
    if (route === "/upload/abort" && method === "POST") return this.uploadAbort(await readJson(req));
    if (parts[1] === "file" && parts.length === 3 && method === "GET") return this.getFile(parts[2]);
    if (route === "/room" && method === "DELETE") {
      await this.destroy();
      return json({ ok: true });
    }
    return json({ error: "not_found" }, 404);
  }

  async init(id, body) {
    if (this.getMeta("expires")) return json({ error: "exists" }, 409);
    const ttl = TTLS[body.ttl];
    const iter = Number(body.iter);
    if (!ttl) return json({ error: "bad_ttl" }, 400);
    if (typeof body.verifier !== "string" || !/^[0-9a-f]{64}$/.test(body.verifier)) return json({ error: "bad_verifier" }, 400);
    if (!Number.isInteger(iter) || iter < ITER_MIN || iter > ITER_MAX) return json({ error: "bad_iter" }, 400);
    let name = null;
    if (body.name) {
      if (!isB64(body.name.iv, 32) || !isB64(body.name.ct, 1024)) return json({ error: "bad_name" }, 400);
      name = JSON.stringify({ iv: body.name.iv, ct: body.name.ct });
    }
    const expires = Date.now() + ttl;
    this.setMeta("id", id);
    this.setMeta("iter", iter);
    this.setMeta("verifier", body.verifier);
    this.setMeta("expires", expires);
    if (name) this.setMeta("name", name);
    await this.ctx.storage.setAlarm(expires);
    return json({ id, expires }, 201);
  }

  async authorized(req) {
    const h = req.headers.get("Authorization") || "";
    const token = h.startsWith("Bearer ") ? h.slice(7) : "";
    if (!token || token.length > 100) return false;
    return sameString(await sha256hex(token), this.getMeta("verifier") || "");
  }

  checkLimit(ip, limit = FAIL_LIMIT) {
    const rows = this.sql.exec("SELECT n, first FROM fails WHERE ip = ?", ip).toArray();
    if (!rows.length) return;
    const { n, first } = rows[0];
    if (Date.now() - first > FAIL_WINDOW) {
      this.sql.exec("DELETE FROM fails WHERE ip = ?", ip);
      return;
    }
    if (n >= limit) {
      throw new HttpError(429, "too_many_attempts", { retryAfter: Math.ceil((first + FAIL_WINDOW - Date.now()) / 1000) });
    }
  }

  recordFail(ip, limit = FAIL_LIMIT) {
    const now = Date.now();
    const rows = this.sql.exec("SELECT n, first FROM fails WHERE ip = ?", ip).toArray();
    let n = 1;
    if (rows.length && now - rows[0].first <= FAIL_WINDOW) {
      n = rows[0].n + 1;
      this.sql.exec("UPDATE fails SET n = ? WHERE ip = ?", n, ip);
    } else {
      this.sql.exec("INSERT OR REPLACE INTO fails (ip, n, first) VALUES (?, ?, ?)", ip, 1, now);
    }
    return Math.max(0, limit - n);
  }

  online(exclude) {
    const ids = new Set();
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === exclude) continue;
      const a = ws.deserializeAttachment();
      if (a && a.auth) ids.add(a.cid || crypto.randomUUID());
    }
    const now = Date.now();
    for (const [k, t] of this.seen) {
      if (now - t < 25_000) ids.add(k);
      else this.seen.delete(k);
    }
    return ids.size;
  }

  broadcast(obj, exclude) {
    const data = JSON.stringify(obj);
    for (const ws of this.ctx.getWebSockets()) {
      if (ws === exclude) continue;
      const a = ws.deserializeAttachment();
      if (!a || !a.auth) continue;
      try { ws.send(data); } catch {}
    }
  }

  broadcastLatest() {
    const row = this.sql.exec("SELECT seq, ts, kind, iv, ct, size FROM msgs ORDER BY seq DESC LIMIT 1").toArray()[0];
    if (row) this.broadcast({ type: "msg", msg: row });
  }

  async webSocketMessage(ws, message) {
    this.ensureSchema();
    const att = ws.deserializeAttachment() || {};
    if (att.auth) return; // clients only talk to the room over HTTP after authenticating
    if (typeof message !== "string" || message.length > 2000) return ws.close(4000, "bad_message");
    let data;
    try { data = JSON.parse(message); } catch { return ws.close(4000, "bad_message"); }
    if (data.type !== "auth") return ws.close(4001, "auth_required");
    const expires = Number(this.getMeta("expires") || 0);
    if (!expires || Date.now() >= expires) {
      ws.send(JSON.stringify({ type: "gone" }));
      return ws.close(4004, "gone");
    }
    try {
      this.checkLimit(att.ip);
    } catch (e) {
      ws.send(JSON.stringify({ type: "error", code: "too_many_attempts", retryAfter: e.extra?.retryAfter }));
      return ws.close(4029, "too_many_attempts");
    }
    const token = String(data.token || "").slice(0, 100);
    if (!token || !sameString(await sha256hex(token), this.getMeta("verifier") || "")) {
      const left = this.recordFail(att.ip);
      ws.send(JSON.stringify({ type: "error", code: "bad_password", left }));
      return ws.close(4003, "bad_password");
    }
    ws.serializeAttachment({ auth: true, cid: String(data.cid || "").slice(0, 40) });
    const online = this.online();
    ws.send(JSON.stringify({ type: "hello", expires, online }));
    this.broadcast({ type: "presence", online }, ws);
  }

  async webSocketClose(ws, code) {
    try { ws.close(code === 1005 ? 1000 : code, "bye"); } catch {}
    this.broadcast({ type: "presence", online: this.online(ws) }, ws);
  }

  async webSocketError(ws) {
    this.broadcast({ type: "presence", online: this.online(ws) }, ws);
  }

  listMessages(url, expires) {
    const after = Math.max(0, parseInt(url.searchParams.get("after") || "0", 10) || 0);
    const rows = this.sql
      .exec("SELECT seq, ts, kind, iv, ct, size FROM msgs WHERE seq > ? ORDER BY seq LIMIT 201", after)
      .toArray();
    const more = rows.length > 200;
    return json({ msgs: rows.slice(0, 200), more, online: this.online(), expires });
  }

  msgCount() {
    return this.sql.exec("SELECT COUNT(*) AS c FROM msgs").one().c;
  }

  postMessage(body) {
    if (!isB64(body.iv, 32) || !isB64(body.ct, 12_000)) return json({ error: "bad_message" }, 400);
    if (this.msgCount() >= MAX_MSGS) return json({ error: "room_full" }, 409);
    this.sql.exec("INSERT INTO msgs (ts, kind, iv, ct) VALUES (?, 'text', ?, ?)", Date.now(), body.iv, body.ct);
    this.broadcastLatest();
    return json({ ok: true }, 201);
  }

  usedBytes() {
    const a = this.sql.exec("SELECT COALESCE(SUM(size), 0) AS s FROM msgs").one().s;
    const b = this.sql.exec("SELECT COALESCE(SUM(size), 0) AS s FROM uploads").one().s;
    return a + b;
  }

  async uploadInit(id, body) {
    const size = Number(body.size);
    if (!Number.isInteger(size) || size <= 16 || size > MAX_CIPHER) return json({ error: "bad_size", max: MAX_FILE }, 400);
    if (this.usedBytes() + size > ROOM_CAP) return json({ error: "room_storage_full" }, 409);
    if (this.msgCount() >= MAX_MSGS) return json({ error: "room_full" }, 409);
    const fkey = `${id}/${crypto.randomUUID()}`;
    const mpu = await this.env.FILES.createMultipartUpload(fkey, {
      httpMetadata: { contentType: "application/octet-stream" },
    });
    this.sql.exec("INSERT INTO uploads (uid, fkey, size, ts) VALUES (?, ?, ?, ?)", mpu.uploadId, fkey, size, Date.now());
    return json({ uploadId: mpu.uploadId });
  }

  getUpload(uid) {
    if (typeof uid !== "string" || uid.length > 1024) throw new HttpError(400, "bad_upload");
    const rows = this.sql.exec("SELECT fkey, size FROM uploads WHERE uid = ?", uid).toArray();
    if (!rows.length) throw new HttpError(404, "upload_not_found");
    return rows[0];
  }

  async uploadPart(url, req) {
    const uid = url.searchParams.get("uid");
    const n = parseInt(url.searchParams.get("n") || "", 10);
    if (!Number.isInteger(n) || n < 1 || n > 10) return json({ error: "bad_part" }, 400);
    const len = Number(req.headers.get("content-length") || 0);
    if (!len || len > MAX_PART) return json({ error: "bad_part_size" }, 400);
    const { fkey } = this.getUpload(uid);
    const mpu = this.env.FILES.resumeMultipartUpload(fkey, uid);
    const part = await mpu.uploadPart(n, await req.arrayBuffer());
    return json({ partNumber: part.partNumber, etag: part.etag });
  }

  async uploadComplete(body) {
    const { fkey, size } = this.getUpload(body.uid);
    if (!isB64(body.iv, 32) || !isB64(body.ct, 4000)) return json({ error: "bad_message" }, 400);
    if (!Array.isArray(body.parts) || !body.parts.length || body.parts.length > 10) return json({ error: "bad_parts" }, 400);
    const parts = body.parts.map((p) => ({ partNumber: Number(p.partNumber), etag: String(p.etag) }));
    const mpu = this.env.FILES.resumeMultipartUpload(fkey, body.uid);
    const obj = await mpu.complete(parts);
    this.sql.exec("DELETE FROM uploads WHERE uid = ?", body.uid);
    if (obj.size !== size || obj.size > MAX_CIPHER) {
      await this.env.FILES.delete(fkey);
      return json({ error: "size_mismatch" }, 400);
    }
    this.sql.exec(
      "INSERT INTO msgs (ts, kind, iv, ct, fkey, size) VALUES (?, 'file', ?, ?, ?, ?)",
      Date.now(), body.iv, body.ct, fkey, obj.size,
    );
    this.broadcastLatest();
    return json({ ok: true }, 201);
  }

  async uploadAbort(body) {
    const { fkey } = this.getUpload(body.uid);
    try {
      await this.env.FILES.resumeMultipartUpload(fkey, body.uid).abort();
    } catch {}
    this.sql.exec("DELETE FROM uploads WHERE uid = ?", body.uid);
    return json({ ok: true });
  }

  async getFile(seqStr) {
    const seq = parseInt(seqStr, 10);
    const rows = this.sql.exec("SELECT fkey FROM msgs WHERE seq = ? AND kind = 'file'", seq).toArray();
    if (!rows.length) return json({ error: "not_found" }, 404);
    const obj = await this.env.FILES.get(rows[0].fkey);
    if (!obj) return json({ error: "not_found" }, 404);
    return new Response(obj.body, {
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(obj.size),
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      },
    });
  }

  // Wipe the room: every R2 object under "<id>/", pending uploads, all SQLite data, the alarm.
  async destroy() {
    const id = this.getMeta("id");
    if (id) {
      for (const u of this.sql.exec("SELECT uid, fkey FROM uploads").toArray()) {
        try {
          await this.env.FILES.resumeMultipartUpload(u.fkey, u.uid).abort();
        } catch {}
      }
      let cursor;
      do {
        const list = await this.env.FILES.list({ prefix: `${id}/`, cursor });
        if (list.objects.length) await this.env.FILES.delete(list.objects.map((o) => o.key));
        cursor = list.truncated ? list.cursor : undefined;
      } while (cursor);
    }
    this.seen.clear();
    for (const ws of this.ctx.getWebSockets()) {
      try { ws.send(JSON.stringify({ type: "gone" })); ws.close(4004, "gone"); } catch {}
    }
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }

  async alarm() {
    this.ensureSchema();
    await this.destroy(); // if this throws, Cloudflare retries the alarm automatically
  }
}
