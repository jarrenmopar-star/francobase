// FrancoBase realtime module (Deno) — logical replication to WebSockets.
//
// How it works (Supabase Realtime parity, lean version):
//  1. Postgres logical replication slot `fb_realtime_slot` (pgoutput plugin,
//     publication `fb_realtime`) streams WAL changes via pg_recvlogical.
//  2. This module parses the pgoutput binary protocol (Begin/Relation/
//     Insert/Update/Delete/Commit) into row-level change events.
//  3. Before broadcasting, EVERY event is re-checked against the
//     subscriber's own SELECT permission: the module asks PostgREST (via
//     the core gateway) for that exact row WITH THE SUBSCRIBER'S JWT.
//     If PostgREST returns the row, the subscriber may see it; otherwise
//     the event is dropped for that subscriber. A row is never broadcast
//     to someone who could not SELECT it.
//  4. DELETE events carry only the primary key (no row data), and only to
//     subscribers whose role can SELECT the table at all.
//  5. Broadcast + Presence (Supabase Realtime parity): named channels over
//     the same WebSocket. {type:"join",channel,token,config:{broadcast:
//     {self,ack},presence:{key,meta},private}} -> joined + presence_state;
//     {type:"broadcast",channel,event,payload} fans out to channel members;
//     presence track/leave/disconnect emit presence_diff joins/leaves.
//     Private channels (name "private:*" or config.private) require an
//     authenticated/service_role JWT; public channels accept any valid
//     JWT (anon/authenticated/service_role). HTTP broadcast:
//     POST /realtime/v1/api/broadcast (service_role) -> 202.
//
// Env: FB_REALTIME_PORT or FB_MODULE_PORT (8200), FB_JWT_SECRET (verify
// subscriber tokens), FB_REPL_PASSWORD (pg_recvlogical), FB_PG_BIN
// (pg_recvlogical dir), FB_CORE_URL (default http://127.0.0.1:8080),
// FB_REALTIME_NO_REPLICATION=1 skips pg_recvlogical (tests/scratch only;
// the live slot is then untouched).
// Config: manifest.json `tables` maps table -> primary-key column.

const PORT = Number(
  Deno.env.get("FB_REALTIME_PORT") ?? Deno.env.get("FB_MODULE_PORT") ?? "8200",
);
const NO_REPLICATION = Deno.env.get("FB_REALTIME_NO_REPLICATION") === "1";
const MAX_SUBSCRIBERS = 500;
const MAX_CHANNELS_PER_SOCKET = 100;
const MAX_PAYLOAD_BYTES = 256 * 1024;
const RATE_LIMIT = 100; // broadcast messages per socket ...
const RATE_WINDOW_MS = 10_000; // ... per 10s window
const JWT_SECRET = Deno.env.get("FB_JWT_SECRET") ?? "";
const REPL_PASSWORD = Deno.env.get("FB_REPL_PASSWORD") ?? "";
const CORE_URL = Deno.env.get("FB_CORE_URL") ?? "http://127.0.0.1:8080";
const SLOT = "fb_realtime_slot";
const PUBLICATION = "fb_realtime";
// Postgres endpoint from env (Neon direct host on Render); local
// defaults keep the VM run unchanged. FB_REPL_USER is its own var —
// FB_PG_USER is the core's app user and must NOT be reused here, only
// francobase_repl carries the REPLICATION attribute.
const PG_HOST = Deno.env.get("FB_PG_HOST") ?? "127.0.0.1";
const PG_PORT = Deno.env.get("FB_PG_PORT") ?? "5432";
const PG_DB = Deno.env.get("FB_PG_DATABASE") ?? "francobase";
const PG_USER = Deno.env.get("FB_REPL_USER") ?? "francobase_repl";
const PGSSLMODE = Deno.env.get("PGSSLMODE") ?? Deno.env.get("FB_PG_SSLMODE") ?? "prefer";

const MANIFEST = JSON.parse(
  await Deno.readTextFile(new URL("./manifest.json", import.meta.url)),
);
const TABLES: Record<string, string> = MANIFEST.tables ?? { ram: "pointer" };

// ---------- pg_recvlogical location ----------
function resolvePgBin(): string {
  const cands: string[] = [];
  if (Deno.env.get("FB_PG_BIN")) cands.push(Deno.env.get("FB_PG_BIN")!);
  for (const d of ["/usr/lib/postgresql"]) {
    try {
      for (const v of Deno.readDirSync(d)) {
        if (v.isDirectory) cands.push(`${d}/${v.name}/bin`);
      }
    } catch { /* ignore */ }
  }
  cands.push("/usr/local/bin");
  for (const dir of cands) {
    try {
      Deno.statSync(`${dir}/pg_recvlogical`);
      return dir;
    } catch { /* next */ }
  }
  return "";
}

// ---------- JWT verify (HS256, WebCrypto) ----------
async function verifyJwt(token: string): Promise<Record<string, unknown> | null> {
  try {
    const parts = token.split(".");
    if (parts.length !== 3 || !JWT_SECRET) return null;
    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(JWT_SECRET),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"],
    );
    const data = new TextEncoder().encode(parts[0] + "." + parts[1]);
    const sig = Uint8Array.from(atob(parts[2].replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
    const ok = await crypto.subtle.verify("HMAC", key, sig, data);
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))));
    if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) return null;
    return payload as Record<string, unknown>;
  } catch {
    return null;
  }
}

// pgoutput parser lives in ./pgoutput.ts (unit-tested separately).
import { PgOutputParser } from "./pgoutput.ts";
import type { Change } from "./pgoutput.ts";

// ---------- subscribers ----------
type Sub = {
  ws: WebSocket;
  table: string;
  token: string;
  sub: string;
  role: string;
};
const subs = new Set<Sub>();
let streamAlive = false;
let lastEventAt: string | null = null;
let lastError: string | null = null;

function send(ws: WebSocket, obj: unknown) {
  try {
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
  } catch { /* ignore */ }
}

// ---------- broadcast + presence channels ----------
type PresenceEntry = {
  key: string;
  meta: Record<string, unknown>;
  online_at: string;
  ref: string;
};
type Member = {
  ws: WebSocket;
  id: string; // per-socket id (presence_ref / anon fallback identity)
  sub: string; // JWT sub, or socket id when the token has none
  role: string;
  self: boolean;
  ack: boolean;
  presenceKey: string | null;
};
type Channel = {
  name: string;
  private: boolean;
  members: Map<WebSocket, Member>;
  presence: Map<WebSocket, PresenceEntry>;
};
type SocketState = {
  id: string;
  channels: Set<string>;
  broadcastTimes: number[];
  cleaned: boolean;
};
const channels = new Map<string, Channel>();
const sockets = new Map<WebSocket, SocketState>();

const CHANNEL_RE = /^[A-Za-z0-9][A-Za-z0-9:_.\-/]{0,127}$/;
function validChannel(name: string): boolean {
  return CHANNEL_RE.test(name) && !name.endsWith(":") && !name.includes("::");
}

function presenceMeta(e: PresenceEntry): Record<string, unknown> {
  return { ...e.meta, online_at: e.online_at, presence_ref: e.ref };
}
// {key: [metas]} — same key from several sockets = several metas (Supabase).
function presenceState(ch: Channel): Record<string, Record<string, unknown>[]> {
  const state: Record<string, Record<string, unknown>[]> = {};
  for (const e of ch.presence.values()) {
    (state[e.key] ??= []).push(presenceMeta(e));
  }
  return state;
}
function sendDiff(
  ch: Channel,
  joins: Record<string, Record<string, unknown>[]>,
  leaves: Record<string, Record<string, unknown>[]>,
  except?: WebSocket,
) {
  for (const m of ch.members.values()) {
    if (except && m.ws === except) continue;
    send(m.ws, { type: "presence_diff", channel: ch.name, joins, leaves });
  }
}
function presenceCount(): number {
  let n = 0;
  for (const ch of channels.values()) n += ch.presence.size;
  return n;
}

// Remove a socket from one channel (leave/disconnect). Emits the presence
// leaves-diff to remaining members and deletes the channel when empty.
function leaveChannel(ws: WebSocket, name: string) {
  const ch = channels.get(name);
  const st = sockets.get(ws);
  if (st) st.channels.delete(name);
  if (!ch) return;
  const entry = ch.presence.get(ws);
  ch.members.delete(ws);
  ch.presence.delete(ws);
  if (entry) {
    sendDiff(ch, {}, { [entry.key]: [presenceMeta(entry)] });
  }
  if (ch.members.size === 0) channels.delete(name);
}

function cleanupSocket(ws: WebSocket) {
  const st = sockets.get(ws);
  if (st?.cleaned) return;
  if (st) st.cleaned = true;
  for (const s of [...subs]) if (s.ws === ws) subs.delete(s);
  if (st) for (const name of [...st.channels]) leaveChannel(ws, name);
  sockets.delete(ws);
}

function deliverBroadcast(
  ch: Channel, event: string, payload: unknown, from: string, sender?: Member,
): number {
  let delivered = 0;
  for (const m of ch.members.values()) {
    if (sender && m.ws === sender.ws && !sender.self) continue;
    send(m.ws, { type: "broadcast", channel: ch.name, event, payload, from });
    delivered++;
  }
  return delivered;
}

// Per-subscriber authorization: ask PostgREST (via the core) for the exact
// row WITH THE SUBSCRIBER'S TOKEN. Returns the row if the subscriber may
// SELECT it, else null. This is the single source of truth — the module
// never trusts its own (repl-role) view of the data.
async function canSelectRow(sub: Sub, change: Change): Promise<Record<string, unknown> | null> {
  try {
    const url = `${CORE_URL}/rest/v1/${change.table}?${change.pk}=eq.${encodeURIComponent(change.pkValue!)}&select=*`;
    const r = await fetch(url, {
      headers: {
        Authorization: `Bearer ${sub.token}`,
        Accept: "application/vnd.pgrst.object+json",
      },
    });
    if (r.status === 200) {
      const row = await r.json();
      return row && typeof row === "object" ? row : null;
    }
    return null;
  } catch {
    return null;
  }
}

// Table-level check (for DELETE): can this subscriber SELECT from the
// table at all? A 200 means yes (even an empty array); 401/403 means no.
async function canSelectTable(sub: Sub, table: string): Promise<boolean> {
  try {
    const r = await fetch(
      `${CORE_URL}/rest/v1/${table}?limit=1&select=*`,
      { headers: { Authorization: `Bearer ${sub.token}` } },
    );
    return r.status === 200;
  } catch {
    return false;
  }
}

async function dispatch(change: Change) {
  lastEventAt = new Date().toISOString();
  for (const sub of [...subs]) {
    if (sub.table !== change.table) continue;
    if (sub.ws.readyState !== WebSocket.OPEN) {
      subs.delete(sub);
      continue;
    }
    if (change.event === "DELETE") {
      if (await canSelectTable(sub, change.table)) {
        send(sub.ws, { type: "change", table: change.table, event: "DELETE", pk: change.pk, pkValue: change.pkValue, row: null });
      }
      continue;
    }
    const row = await canSelectRow(sub, change);
    if (row) {
      send(sub.ws, { type: "change", table: change.table, event: change.event, pk: change.pk, pkValue: change.pkValue, row });
    }
    // else: subscriber could not SELECT this row — drop silently.
  }
}

// ---------- pg_recvlogical stream ----------
async function runPgRecvlogical(pgBin: string): Promise<void> {
  // Create the slot if missing (errors when it already exists — ignored).
  const create = new Deno.Command(`${pgBin}/pg_recvlogical`, {
    args: ["-h", PG_HOST, "-p", PG_PORT, "-U", PG_USER, "-d", PG_DB,
      "--slot", SLOT, "--create-slot", "--plugin", "pgoutput",
      "-o", "proto_version=1", "-o", `publication_names=${PUBLICATION}`],
    env: { PGPASSWORD: REPL_PASSWORD, PGSSLMODE },
    stdout: "piped", stderr: "piped",
  });
  const c = await create.output();
  const cerr = new TextDecoder().decode(c.stderr);
  if (c.code !== 0 && !cerr.includes("already exists")) {
    console.error(`slot create failed: ${cerr.trim()}`);
  }

  const parser = new PgOutputParser(TABLES);
  let firstStream = true;
  while (true) {
    if (!firstStream) {
      /* Self-heal: slot may have been invalidated while disconnected
         (Neon scale-to-zero/restart). Recreate if missing; tell clients
         to resync because changes during the gap were not streamed. */
      try {
        const re = new Deno.Command(`${pgBin}/pg_recvlogical`, {
          args: ["-h", PG_HOST, "-p", PG_PORT, "-U", PG_USER, "-d", PG_DB,
            "--slot", SLOT, "--create-slot", "--plugin", "pgoutput",
            "-o", "proto_version=1", "-o", `publication_names=${PUBLICATION}`],
          env: { PGPASSWORD: REPL_PASSWORD, PGSSLMODE },
          stdout: "piped", stderr: "piped",
        });
        const ro = await re.output();
        const rerr = new TextDecoder().decode(ro.stderr);
        if (ro.code !== 0 && !rerr.includes("already exists"))
          console.error(`slot recreate failed: ${rerr.trim()}`);
        else if (ro.code === 0) console.log("replication slot recreated after disconnect");
      } catch (e) { console.error(`slot recreate error: ${e}`); }
      for (const ws of sockets.keys()) send(ws, { type: "system", event: "resync" });
    }
    firstStream = false;
    console.log("starting pg_recvlogical stream...");
    const cmd = new Deno.Command(`${pgBin}/pg_recvlogical`, {
      args: ["-h", PG_HOST, "-p", PG_PORT, "-U", PG_USER, "-d", PG_DB,
        "--slot", SLOT, "--start", "-f", "-",
        "--plugin", "pgoutput", "-o", "proto_version=1", "-o", `publication_names=${PUBLICATION}`],
      env: { PGPASSWORD: REPL_PASSWORD, PGSSLMODE },
      stdout: "piped", stderr: "piped",
    });
    let child: Deno.ChildProcess;
    try {
      child = cmd.spawn();
    } catch (e) {
      lastError = `spawn failed: ${e}`;
      console.error(lastError);
      await new Promise((r) => setTimeout(r, 5000));
      continue;
    }
    streamAlive = true;
    lastError = null;
    // Drain stderr so it never blocks the child.
    (async () => {
      try {
        for await (const chunk of child.stderr) {
          const line = new TextDecoder().decode(chunk).trim();
          if (line) console.error(`pg_recvlogical: ${line}`);
        }
      } catch { /* ignore */ }
    })();
    try {
      for await (const chunk of child.stdout) {
        let changes: Change[];
        try {
          changes = parser.feed(chunk);
        } catch (e) {
          console.error(`parser error (restarting stream): ${e}`);
          break;
        }
        for (const ch of changes) {
          dispatch(ch).catch((e) => console.error(`dispatch failed: ${e}`));
        }
      }
    } catch (e) {
      console.error(`stream read failed: ${e}`);
    }
    streamAlive = false;
    try { child.kill("SIGTERM"); } catch { /* ignore */ }
    await child.status.catch(() => undefined);
    console.log("pg_recvlogical stream ended — restarting in 5s");
    await new Promise((r) => setTimeout(r, 5000));
  }
}

// ---------- HTTP + WebSocket server ----------
async function handleJoin(socket: WebSocket, st: SocketState, msg: Record<string, unknown>) {
  const name = String(msg.channel ?? "");
  if (!validChannel(name)) { send(socket, { type: "error", error: `invalid channel: ${name}` }); return; }
  const config = (msg.config && typeof msg.config === "object")
    ? msg.config as Record<string, unknown> : {};
  const token = String(msg.token ?? msg.access_token ?? config.token ?? "");
  const claims = await verifyJwt(token);
  if (!claims) { send(socket, { type: "error", error: "invalid or expired token" }); return; }
  const role = String(claims.role ?? "anon");
  const wantPrivate = name.startsWith("private:") || config.private === true;
  let ch = channels.get(name);
  if (ch && wantPrivate && !ch.private) {
    send(socket, { type: "error", error: "channel exists as public" });
    return;
  }
  const isPrivate = ch ? ch.private : wantPrivate;
  if (isPrivate && role !== "authenticated" && role !== "service_role") {
    send(socket, { type: "error", error: "private channel requires authenticated token" });
    return;
  }
  if (!ch) {
    ch = { name, private: isPrivate, members: new Map(), presence: new Map() };
    channels.set(name, ch);
  }
  const already = ch.members.has(socket);
  if (!already && st.channels.size >= MAX_CHANNELS_PER_SOCKET) {
    send(socket, { type: "error", error: "too many channels" });
    return;
  }
  const bcast = (config.broadcast && typeof config.broadcast === "object")
    ? config.broadcast as Record<string, unknown> : {};
  const pres = (config.presence && typeof config.presence === "object")
    ? config.presence as Record<string, unknown> : null;
  const member: Member = {
    ws: socket, id: st.id,
    sub: claims.sub ? String(claims.sub) : st.id,
    role,
    self: bcast.self === true,
    ack: bcast.ack === true,
    presenceKey: pres ? String(pres.key ?? claims.sub ?? st.id).slice(0, 128) : null,
  };
  ch.members.set(socket, member);
  st.channels.add(name);
  if (pres && member.presenceKey) {
    const meta = (pres.meta && typeof pres.meta === "object" && !Array.isArray(pres.meta))
      ? pres.meta as Record<string, unknown> : {};
    const prev = ch.presence.get(socket);
    const entry: PresenceEntry = {
      key: member.presenceKey, meta,
      online_at: prev?.online_at ?? new Date().toISOString(), ref: st.id,
    };
    ch.presence.set(socket, entry);
    if (!prev || prev.key !== entry.key) {
      const leaves = prev && prev.key !== entry.key
        ? { [prev.key]: [presenceMeta(prev)] } : {};
      sendDiff(ch, { [entry.key]: [presenceMeta(entry)] }, leaves, socket);
    }
  }
  send(socket, { type: "joined", channel: name, private: isPrivate });
  send(socket, { type: "presence_state", channel: name, state: presenceState(ch) });
}

function handleBroadcast(socket: WebSocket, st: SocketState, msg: Record<string, unknown>) {
  const now = Date.now();
  st.broadcastTimes = st.broadcastTimes.filter((t) => now - t < RATE_WINDOW_MS);
  if (st.broadcastTimes.length >= RATE_LIMIT) {
    send(socket, { type: "error", error: "broadcast rate limit exceeded" });
    return;
  }
  const name = String(msg.channel ?? "");
  const ch = channels.get(name);
  const member = ch?.members.get(socket);
  if (!ch || !member) { send(socket, { type: "error", error: `not joined to channel: ${name}` }); return; }
  const event = String(msg.event ?? "");
  if (!event || event.length > 128) { send(socket, { type: "error", error: "invalid event" }); return; }
  const payload = msg.payload ?? {};
  if (JSON.stringify(payload).length > MAX_PAYLOAD_BYTES) {
    send(socket, { type: "error", error: "payload too large" });
    return;
  }
  st.broadcastTimes.push(now);
  deliverBroadcast(ch, event, payload, member.sub, member);
  if (member.ack) send(socket, { type: "broadcast_ack", channel: name, event });
}

function handlePresence(socket: WebSocket, msg: Record<string, unknown>) {
  const name = String(msg.channel ?? "");
  const ch = channels.get(name);
  const member = ch?.members.get(socket);
  if (!ch || !member) { send(socket, { type: "error", error: `not joined to channel: ${name}` }); return; }
  if (msg.event === "untrack") {
    const prev = ch.presence.get(socket);
    if (prev) {
      ch.presence.delete(socket);
      sendDiff(ch, {}, { [prev.key]: [presenceMeta(prev)] });
    }
    return;
  }
  if (msg.event !== "track") { send(socket, { type: "error", error: "unknown presence event" }); return; }
  const meta = (msg.meta && typeof msg.meta === "object" && !Array.isArray(msg.meta))
    ? msg.meta as Record<string, unknown> : {};
  if (JSON.stringify(meta).length > MAX_PAYLOAD_BYTES) {
    send(socket, { type: "error", error: "payload too large" });
    return;
  }
  const prev = ch.presence.get(socket);
  const key = member.presenceKey ?? member.sub;
  member.presenceKey = key;
  const entry: PresenceEntry = {
    key, meta, online_at: prev?.online_at ?? new Date().toISOString(), ref: member.id,
  };
  ch.presence.set(socket, entry);
  sendDiff(ch, { [key]: [presenceMeta(entry)] }, {});
}

function wsHandler(req: Request): Response {
  if (sockets.size >= MAX_SUBSCRIBERS) {
    return Response.json({ ok: false, error: "too many subscribers" }, { status: 503 });
  }
  const { socket, response } = Deno.upgradeWebSocket(req);
  const st: SocketState = {
    id: crypto.randomUUID(), channels: new Set(), broadcastTimes: [], cleaned: false,
  };
  sockets.set(socket, st);
  socket.onmessage = async (ev) => {
    const raw = typeof ev.data === "string" ? ev.data : "";
    if (raw.length > MAX_PAYLOAD_BYTES + 65536) {
      send(socket, { type: "error", error: "payload too large" });
      return;
    }
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(raw);
    } catch {
      send(socket, { type: "error", error: "invalid json" });
      return;
    }
    const kind = String(msg.type ?? msg.action ?? "");
    if (kind === "ping") { send(socket, { type: "pong" }); return; }
    if (kind === "subscribe") {
      const table = String(msg.table ?? "");
      const token = String(msg.token ?? "");
      if (!(table in TABLES)) { send(socket, { type: "error", error: `unknown table: ${table}` }); return; }
      if (subs.size >= MAX_SUBSCRIBERS) { send(socket, { type: "error", error: "too many subscribers" }); return; }
      const claims = await verifyJwt(token);
      if (!claims) { send(socket, { type: "error", error: "invalid or expired token" }); return; }
      const sub: Sub = {
        ws: socket, table, token,
        sub: String(claims.sub ?? claims.role ?? "unknown"),
        role: String(claims.role ?? "authenticated"),
      };
      subs.add(sub);
      send(socket, { type: "subscribed", table, role: sub.role });
      return;
    }
    if (kind === "unsubscribe") {
      const table = String(msg.table ?? "");
      for (const s of [...subs]) if (s.ws === socket && s.table === table) subs.delete(s);
      send(socket, { type: "unsubscribed", table });
      return;
    }
    if (kind === "join") { await handleJoin(socket, st, msg); return; }
    if (kind === "leave") {
      const name = String(msg.channel ?? "");
      if (!st.channels.has(name)) { send(socket, { type: "error", error: `not joined to channel: ${name}` }); return; }
      leaveChannel(socket, name);
      send(socket, { type: "left", channel: name });
      return;
    }
    if (kind === "broadcast") { handleBroadcast(socket, st, msg); return; }
    if (kind === "presence") { handlePresence(socket, msg); return; }
    send(socket, { type: "error", error: "unknown action" });
  };
  socket.onclose = () => cleanupSocket(socket);
  socket.onerror = () => cleanupSocket(socket);
  return response;
}

// POST /realtime/v1/api/broadcast (Supabase HTTP broadcast): service_role
// only; delivers each message to that channel's members. /v1/... alias is
// the path after the core strips its /realtime module prefix.
async function httpBroadcast(req: Request): Promise<Response> {
  if (req.method !== "POST") {
    return Response.json({ ok: false, error: "method not allowed" }, { status: 405 });
  }
  const auth = req.headers.get("authorization") ?? "";
  const claims = await verifyJwt(auth.replace(/^Bearer\s+/i, ""));
  if (!claims || claims.role !== "service_role") {
    return Response.json({ ok: false, error: "service_role token required" }, { status: 401 });
  }
  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return Response.json({ ok: false, error: "invalid json" }, { status: 400 });
  }
  const messages = Array.isArray(body.messages) ? body.messages : null;
  if (!messages || messages.length > 100) {
    return Response.json({ ok: false, error: "messages array required (max 100)" }, { status: 400 });
  }
  let delivered = 0;
  for (const m of messages as Record<string, unknown>[]) {
    const topic = String(m?.topic ?? "");
    const event = String(m?.event ?? "");
    if (!validChannel(topic) || !event || event.length > 128) {
      return Response.json({ ok: false, error: "invalid topic or event" }, { status: 400 });
    }
    const payload = m.payload ?? {};
    if (JSON.stringify(payload).length > MAX_PAYLOAD_BYTES) {
      return Response.json({ ok: false, error: "payload too large" }, { status: 413 });
    }
    const ch = channels.get(topic);
    if (ch) delivered += deliverBroadcast(ch, event, payload, "service_role");
  }
  return Response.json({ ok: true, delivered }, { status: 202 });
}

Deno.serve({ port: PORT, hostname: "127.0.0.1" }, (req) => {
  const url = new URL(req.url);
  if (url.pathname === "/ws") return wsHandler(req);
  if (url.pathname === "/realtime/v1/api/broadcast" || url.pathname === "/v1/api/broadcast") {
    return httpBroadcast(req);
  }
  if (url.pathname === "/health") {
    return Response.json({
      ok: true, module: "realtime", stream_alive: streamAlive,
      subscribers: subs.size, tables: Object.keys(TABLES),
      last_event_at: lastEventAt, last_error: lastError,
      connections: sockets.size, channels: channels.size,
      presence: presenceCount(),
    });
  }
  if (url.pathname === "/") {
    return Response.json({
      ok: true, module: "realtime", version: MANIFEST.version,
      tables: TABLES, slot: SLOT, publication: PUBLICATION,
      usage: "GET /ws (WebSocket): {\"action\":\"subscribe\",\"table\":\"ram\",\"token\":\"<jwt>\"} for postgres_changes; {\"type\":\"join\",\"channel\":\"room1\",\"token\":\"<jwt>\",\"config\":{\"broadcast\":{\"self\":false,\"ack\":false},\"presence\":{\"key\":\"user-1\"}}} then {\"type\":\"broadcast\",\"channel\":\"room1\",\"event\":\"cursor\",\"payload\":{}} / {\"type\":\"presence\",\"channel\":\"room1\",\"event\":\"track\",\"meta\":{}}. POST /realtime/v1/api/broadcast (service_role) for HTTP broadcast.",
    });
  }
  return Response.json({ ok: false, error: "not found" }, { status: 404 });
});

if (!JWT_SECRET) {
  console.error("FATAL: FB_JWT_SECRET is required in the module env");
  Deno.exit(1);
}
console.log(`realtime module listening on 127.0.0.1:${PORT} tables=${Object.keys(TABLES).join(",")}`);
if (NO_REPLICATION) {
  console.log("FB_REALTIME_NO_REPLICATION=1 — pg_recvlogical skipped (broadcast/presence only)");
} else {
  const pgBin = resolvePgBin();
  if (!pgBin) {
    console.error("FATAL: pg_recvlogical not found (FB_PG_BIN / /usr/lib/postgresql/*/bin / /usr/local/bin)");
    Deno.exit(1);
  }
  if (!REPL_PASSWORD) {
    console.error("FATAL: FB_REPL_PASSWORD is required in the module env");
    Deno.exit(1);
  }
  runPgRecvlogical(pgBin);
}
