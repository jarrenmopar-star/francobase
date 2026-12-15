// FrancoBase core — Auth v2 (Supabase Auth parity, 2026-12-06).
//
// Routes (both prefixes; legacy shapes preserved where they existed):
//   POST /auth/register | /auth/login | /auth/refresh | /auth/logout | GET /auth/me
//   POST /auth/v1/signup            (email+password, or anonymous when no email)
//   POST /auth/v1/token?grant_type=password|refresh_token
//   POST /auth/v1/logout            GET/PUT /auth/v1/user
//   POST /auth/v1/recover           POST /auth/v1/otp        (magic link + 6-digit code)
//   POST|GET /auth/v1/verify        (token_hash link, or email+code)
//   GET|POST /auth/v1/admin/users   GET|PUT|DELETE /auth/v1/admin/users/:id  (service_role)
//   GET|POST /auth/v1/factors       POST /auth/v1/factors/:id/challenge|verify
//   DELETE /auth/v1/factors/:id     (TOTP MFA, RFC 6238, Node crypto only)
//   GET  /auth/v1/authorize?provider=google&redirect_to=..  (OAuth)
//   GET  /auth/v1/callback          (OAuth code exchange -> session fragment)
// The same v1 routes also answer under /auth/* (without the v1 segment).
//
// Email is never sent from core: flows queue rows in auth.mail_queue and
// bin/mail-worker.py drains them via Resend. Action links point at
// FB_SITE_URL (default https://relay.wantprompt.com) + /auth/v1/verify?...
// Env flags: FB_AUTH_CONFIRM=1 requires email confirmation before login
// (default off: signup auto-confirms so existing apps keep working);
// FB_AUTH_DEV_LINKS=1 echoes action_link in signup/recover/otp responses
// (default off — dev/test only, the link is a bearer credential).
//
// Security: one-time + refresh tokens are SHA-256 hashed at rest and
// single-use; refresh rotation with reuse detection (presenting a revoked
// refresh token revokes every session for that user); banned users cannot
// login or refresh; recover/otp/signup are rate limited per IP+email and
// recover/otp answers never reveal whether an account exists. MFA secrets
// are AES-256-GCM encrypted at rest. Never log tokens or secrets.
"use strict";
const crypto = require("crypto");
const defaultDb = require("./db");
const defaultJwt = require("./jwt");

const ACCESS_TTL_S = 15 * 60; // 15 min access tokens (same as v1)
const REFRESH_TTL_DAYS = 30;
const ONE_TIME_TTL_S = { recovery: 3600, magiclink: 3600, confirmation: 24 * 3600, email_change: 24 * 3600 };
const USER_COLS =
  "id, email, role, created_at, updated_at, user_metadata, app_metadata, " +
  "email_confirmed_at, last_sign_in_at, banned_until, is_anonymous, phone";
const EMAIL_RE = /^(?=.{3,254}$)[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,63}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// ---------- context ----------
// handle() receives helpers from server.js; the defaults let issueTokens /
// publicUser be used standalone (tests, future modules).
function ctx(helpers) {
  const h = helpers || {};
  return {
    send: h.send,
    readJson: h.readJson,
    readBody: h.readBody,
    bearer: h.bearer,
    requireAuth: h.requireAuth,
    db: h.db || defaultDb,
    jwt: h.jwt || defaultJwt,
    env: h.env || defaultDb.loadEnv(),
  };
}
function secret(c) {
  const s = c.env.FB_JWT_SECRET;
  if (!s) throw Object.assign(new Error("FB_JWT_SECRET missing"), { status: 500 });
  return s;
}
function siteUrl(c) {
  return String(c.env.FB_SITE_URL || "https://relay.wantprompt.com").replace(/\/+$/, "");
}
function confirmRequired(c) { return c.env.FB_AUTH_CONFIRM === "1"; }
function devLinks(c) { return c.env.FB_AUTH_DEV_LINKS === "1"; }

// ---------- small helpers (semantics copied from server.js) ----------
function sha256hex(s) { return crypto.createHash("sha256").update(s).digest("hex"); }
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 64);
  return `scrypt:${salt.toString("hex")}:${hash.toString("hex")}`;
}
function verifyPassword(password, stored) {
  const parts = String(stored || "").split(":");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const salt = Buffer.from(parts[1], "hex");
  const hash = Buffer.from(parts[2], "hex");
  const test = crypto.scryptSync(password, salt, 64);
  return test.length === hash.length && crypto.timingSafeEqual(test, hash);
}
const COMMON_PASSWORDS = new Set(["password", "password1", "123456", "12345678", "123456789", "qwerty", "letmein", "admin", "welcome", "monkey", "dragon", "football", "iloveyou", "123123", "111111"]);
function isStrongPassword(pw) {
  if (typeof pw !== "string" || pw.length < 12 || pw.length > 1024) return false;
  if (COMMON_PASSWORDS.has(pw.toLowerCase())) return false;
  return /[A-Za-z]/.test(pw) && /[0-9]/.test(pw);
}
const WEAK_PW_MSG = "password must be at least 12 characters with a letter and a number";

// Rate limiting: same sliding-window pattern as server.js rateLimited(),
// keyed per IP + email + route so one address can't be mail-bombed and
// one IP can't spray many addresses at full speed either.
const RATE = new Map();
function rateLimited(ip, route, email, max = 10, windowMs = 5 * 60 * 1000) {
  const now = Date.now();
  const em = String(email || "").toLowerCase();
  // The email-only key bounds per-account attempts even when the caller
  // rotates X-Forwarded-For (clientIp trusts its first entry, which a
  // remote caller controls) — previously that reset every bucket.
  const keys = [
    [ip + ":" + route, max * 3],
    [ip + ":" + route + ":" + em, max],
    ...(em ? [[route + ":email:" + em, max * 3]] : []),
  ];
  for (const [key, cap] of keys) {
    const arr = (RATE.get(key) || []).filter((t) => now - t < windowMs);
    if (arr.length >= cap) return true;
    arr.push(now);
    RATE.set(key, arr);
  }
  return false;
}
setInterval(() => {
  const now = Date.now();
  for (const [k, arr] of RATE) {
    const kept = arr.filter((t) => now - t < 5 * 60 * 1000);
    if (kept.length) RATE.set(k, kept); else RATE.delete(k);
  }
}, 3600 * 1000).unref();
function clientIp(req) {
  const xff = req.headers && req.headers["x-forwarded-for"];
  if (xff) return String(xff).split(",")[0].trim();
  return (req.socket && req.socket.remoteAddress) || "unknown";
}

// ---------- user shape ----------
function publicUser(u) {
  if (!u) return null;
  const provider = u.is_anonymous ? "anonymous" : "email";
  const appMeta = { provider, providers: [provider], ...(u.app_metadata || {}) };
  return {
    id: u.id,
    aud: "authenticated",
    role: u.role || "authenticated",
    email: u.email || "",
    email_confirmed_at: u.email_confirmed_at || null,
    phone: u.phone || "",
    last_sign_in_at: u.last_sign_in_at || null,
    app_metadata: appMeta,
    user_metadata: u.user_metadata || {},
    identities: u.email
      ? [{
          identity_id: u.id, id: u.id, user_id: u.id, provider: "email",
          identity_data: { email: u.email, email_verified: !!u.email_confirmed_at },
          created_at: u.created_at, updated_at: u.updated_at || u.created_at,
        }]
      : [],
    is_anonymous: !!u.is_anonymous,
    banned_until: u.banned_until || null,
    created_at: u.created_at,
    updated_at: u.updated_at || u.created_at,
  };
}
function isBanned(u) {
  return !!(u && u.banned_until && new Date(u.banned_until).getTime() > Date.now());
}

// ---------- DB access ----------
async function getUserById(c, id) {
  if (!UUID_RE.test(String(id || ""))) return null;
  const rows = await c.db.query(
    `SELECT ${USER_COLS} FROM auth.users WHERE id = ${c.db.lit(id)}`);
  return rows[0] || null;
}
async function getUserByEmail(c, email, withPassword) {
  const rows = await c.db.query(
    `SELECT ${USER_COLS}${withPassword ? ", password_hash" : ""} FROM auth.users WHERE email = ${c.db.lit(email)}`);
  return rows[0] || null;
}
async function touchSignIn(c, userId) {
  await c.db.queryReturning(
    `UPDATE auth.users SET last_sign_in_at = now(), updated_at = now() WHERE id = ${c.db.lit(userId)} RETURNING id`);
}

// ---------- sessions ----------
async function issueTokens(user, helpers, opts = {}) {
  const c = ctx(helpers);
  // Enrich minimal {id,email,role} callers (legacy server.js shape) so the
  // JWT carries the full Supabase claim set.
  let u = user;
  if (!u || u.user_metadata === undefined) {
    const full = u && u.id ? await getUserById(c, u.id) : null;
    if (full) u = full;
  }
  const sessionId = opts.session_id || crypto.randomUUID();
  const aal = opts.aal || "aal1";
  const access = c.jwt.sign(
    {
      sub: u.id,
      role: u.role || "authenticated",
      aud: "authenticated",
      email: u.email || "",
      user_metadata: u.user_metadata || {},
      app_metadata: publicUser(u).app_metadata,
      is_anonymous: !!u.is_anonymous,
      aal,
      session_id: sessionId,
    },
    secret(c), ACCESS_TTL_S);
  const refreshRaw = crypto.randomBytes(32).toString("hex");
  const expires = new Date(Date.now() + REFRESH_TTL_DAYS * 24 * 3600 * 1000).toISOString();
  await c.db.queryReturning(
    `INSERT INTO auth.refresh_tokens (user_id, token_hash, expires_at, session_id, aal) ` +
    `VALUES (${c.db.lit(u.id)}, ${c.db.lit(sha256hex(refreshRaw))}, ${c.db.lit(expires)}, ${c.db.lit(sessionId)}, ${c.db.lit(aal)}) RETURNING id`);
  return {
    access_token: access,
    refresh_token: refreshRaw,
    token_type: "bearer",
    expires_in: ACCESS_TTL_S,
    expires_at: Math.floor(Date.now() / 1000) + ACCESS_TTL_S,
  };
}
async function sessionResponse(c, user, opts) {
  const tokens = await issueTokens(user, c, opts);
  return { ...tokens, user: publicUser(user) };
}

// ---------- one-time tokens + mail ----------
function actionLink(c, rawToken, type) {
  return `${siteUrl(c)}/auth/v1/verify?token_hash=${encodeURIComponent(rawToken)}&type=${encodeURIComponent(type)}`;
}
// Creates a one-time token row. Link tokens are 32 random bytes; codes are
// 6 digits with the hash bound to user+purpose (a bare 6-digit hash would
// collide across users and be trivially enumerable from a DB leak).
async function createOneTimeToken(c, userId, purpose, opts = {}) {
  if (!opts.keepExisting) {
    await c.db.queryReturning(
      `UPDATE auth.one_time_tokens SET used_at = now() ` +
      `WHERE user_id = ${c.db.lit(userId)} AND purpose = ${c.db.lit(purpose)} AND used_at IS NULL RETURNING id`);
  }
  const raw = opts.code
    ? String(crypto.randomInt(0, 1000000)).padStart(6, "0")
    : crypto.randomBytes(32).toString("hex");
  const hash = opts.code ? sha256hex(`${userId}:${purpose}:${raw}`) : sha256hex(raw);
  const expires = new Date(Date.now() + ONE_TIME_TTL_S[purpose] * 1000).toISOString();
  await c.db.queryReturning(
    `INSERT INTO auth.one_time_tokens (user_id, purpose, token_hash, new_email, expires_at) ` +
    `VALUES (${c.db.lit(userId)}, ${c.db.lit(purpose)}, ${c.db.lit(hash)}, ${c.db.lit(opts.newEmail || null)}, ${c.db.lit(expires)}) RETURNING id`);
  return raw;
}
function escapeHtml(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
async function queueMail(c, to, subject, text, html) {
  await c.db.queryReturning(
    `INSERT INTO auth.mail_queue (to_email, subject, body_text, body_html) ` +
    `VALUES (${c.db.lit(to)}, ${c.db.lit(subject)}, ${c.db.lit(text)}, ${c.db.lit(html || null)}) RETURNING id`);
}
const MAIL_COPY = {
  confirmation: { subject: "Confirm your email", lead: "Confirm your email address to finish creating your account:" },
  recovery: { subject: "Reset your password", lead: "Use this link to reset your password:" },
  magiclink: { subject: "Your sign-in link", lead: "Use this link to sign in:" },
  email_change: { subject: "Confirm your new email", lead: "Confirm this as your new email address:" },
};
async function sendActionMail(c, user, purpose, type, opts = {}) {
  const { code: wantCode, ...tokenOpts } = opts;
  const raw = await createOneTimeToken(c, user.id, purpose, tokenOpts);
  const link = actionLink(c, raw, type);
  const copy = MAIL_COPY[purpose];
  let text = `${copy.lead}\n\n${link}\n`;
  let html = `<p>${escapeHtml(copy.lead)}</p><p><a href="${escapeHtml(link)}">${escapeHtml(link)}</a></p>`;
  if (wantCode) {
    // Magic-link mail carries both the link and a 6-digit code; each is its
    // own single-use token row, so using one does not burn the other.
    const code = await createOneTimeToken(c, user.id, purpose, { code: true, keepExisting: true });
    text += `\nOr enter this code: ${code}\n`;
    html += `<p>Or enter this code: <b>${code}</b></p>`;
  }
  text += `\nIf you did not request this, you can ignore this email.\n`;
  await queueMail(c, opts.to || user.email, copy.subject, text, html);
  return link;
}

// ---------- error shapes ----------
// Legacy routes keep {ok:false,error}; v1 routes use the GoTrue shape
// {code,error_code,msg} (supabase-js reads msg/message).
function legacyError(res, c, status, error) {
  return c.send(res, status, { ok: false, error });
}
function v1Error(res, c, status, errorCode, msg) {
  return c.send(res, status, { code: status, error_code: errorCode, msg, message: msg });
}
function authError(res, c, legacy, status, errorCode, msg) {
  return legacy ? legacyError(res, c, status, msg) : v1Error(res, c, status, errorCode, msg);
}

// ---------- core flows (shared by legacy + v1) ----------
async function signup(c, body, ip) {
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  const anonymous = body.is_anonymous === true || body.anonymous === true || (!email && !password);
  if (anonymous) {
    const rows = await c.db.queryReturning(
      `INSERT INTO auth.users (email, password_hash, role, is_anonymous, user_metadata, app_metadata) ` +
      `VALUES (NULL, NULL, 'authenticated', true, ${c.db.lit(JSON.stringify(body.data || body.user_metadata || {}))}::jsonb, ` +
      `${c.db.lit(JSON.stringify({ provider: "anonymous", providers: ["anonymous"] }))}::jsonb) RETURNING ${USER_COLS}`);
    const user = rows[0];
    await touchSignIn(c, user.id);
    return { status: 200, session: await sessionResponse(c, { ...user, last_sign_in_at: new Date().toISOString() }) };
  }
  if (!EMAIL_RE.test(email)) return { status: 400, errorCode: "validation_failed", error: "valid email required" };
  if (!isStrongPassword(password)) return { status: 400, errorCode: "weak_password", error: WEAK_PW_MSG };
  if (rateLimited(ip, "signup", email)) return { status: 429, errorCode: "over_request_rate_limit", error: "too many attempts, try again later" };
  const existing = await getUserByEmail(c, email);
  if (existing) {
    if (confirmRequired(c)) {
      // GoTrue anti-enumeration: look like a fresh unconfirmed signup.
      return { status: 200, obfuscated: { ...publicUser({ ...existing, id: crypto.randomUUID(), email_confirmed_at: null }), identities: [] } };
    }
    return { status: 422, errorCode: "user_already_exists", error: "email already registered" };
  }
  const userMeta = body.data || body.user_metadata || {};
  const confirmed = !confirmRequired(c);
  const rows = await c.db.queryReturning(
    `INSERT INTO auth.users (email, password_hash, role, user_metadata, app_metadata, email_confirmed_at, phone) ` +
    `VALUES (${c.db.lit(email)}, ${c.db.lit(hashPassword(password))}, 'authenticated', ` +
    `${c.db.lit(JSON.stringify(userMeta))}::jsonb, ${c.db.lit(JSON.stringify({ provider: "email", providers: ["email"] }))}::jsonb, ` +
    `${confirmed ? "now()" : "NULL"}, ${c.db.lit(body.phone ? String(body.phone) : null)}) RETURNING ${USER_COLS}`);
  const user = rows[0];
  if (!confirmed) {
    const link = await sendActionMail(c, user, "confirmation", "signup");
    return { status: 200, user, confirmationRequired: true, actionLink: link };
  }
  await touchSignIn(c, user.id);
  return { status: 200, user, session: await sessionResponse(c, user) };
}

async function passwordLogin(c, body, ip) {
  const email = String(body.email || "").trim().toLowerCase();
  const password = String(body.password || "");
  if (rateLimited(ip, "login", email)) {
    return { status: 429, errorCode: "over_request_rate_limit", error: "too many attempts, try again later" };
  }
  const user = email ? await getUserByEmail(c, email, true) : null;
  if (!user || !user.password_hash || !verifyPassword(password, user.password_hash)) {
    return { status: 401, errorCode: "invalid_credentials", error: "invalid email or password" };
  }
  if (isBanned(user)) return { status: 403, errorCode: "user_banned", error: "user is banned" };
  if (confirmRequired(c) && !user.email_confirmed_at) {
    return { status: 403, errorCode: "email_not_confirmed", error: "email not confirmed" };
  }
  await touchSignIn(c, user.id);
  const { password_hash, ...pub } = user;
  return { status: 200, user: pub, session: await sessionResponse(c, pub) };
}

async function refreshSession(c, body) {
  const raw = String(body.refresh_token || "");
  if (!raw) return { status: 400, errorCode: "validation_failed", error: "refresh_token required" };
  const rows = await c.db.query(
    `SELECT rt.id, rt.user_id, rt.revoked, rt.expires_at, rt.session_id, rt.aal FROM auth.refresh_tokens rt ` +
    `WHERE rt.token_hash = ${c.db.lit(sha256hex(raw))}`);
  if (!rows.length) return { status: 401, errorCode: "refresh_token_not_found", error: "invalid or expired refresh token" };
  const row = rows[0];
  if (row.revoked) {
    // Reuse of a rotated/revoked token = probable theft: kill every
    // session for the user (Supabase reuse detection).
    await c.db.queryReturning(
      `UPDATE auth.refresh_tokens SET revoked = true, revoked_at = COALESCE(revoked_at, now()) ` +
      `WHERE user_id = ${c.db.lit(row.user_id)} AND revoked = false RETURNING id`);
    return { status: 401, errorCode: "refresh_token_already_used", error: "refresh token reuse detected; all sessions revoked" };
  }
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    return { status: 401, errorCode: "refresh_token_not_found", error: "invalid or expired refresh token" };
  }
  const user = await getUserById(c, row.user_id);
  if (!user) return { status: 401, errorCode: "user_not_found", error: "invalid or expired refresh token" };
  if (isBanned(user)) return { status: 403, errorCode: "user_banned", error: "user is banned" };
  await c.db.queryReturning(
    `UPDATE auth.refresh_tokens SET revoked = true, revoked_at = now() WHERE id = ${c.db.lit(row.id)} RETURNING id`);
  return {
    status: 200, user,
    session: await sessionResponse(c, user, { session_id: row.session_id || undefined, aal: row.aal || "aal1" }),
  };
}

async function logout(c, req, body) {
  const raw = String(body.refresh_token || "");
  if (raw) {
    await c.db.queryReturning(
      `UPDATE auth.refresh_tokens SET revoked = true, revoked_at = now() WHERE token_hash = ${c.db.lit(sha256hex(raw))} RETURNING id`);
    return { status: 200 };
  }
  // Bearer logout: scope=local revokes only this session, default (global)
  // revokes all of the user's refresh tokens — GoTrue semantics.
  let claims = null;
  try { claims = c.requireAuth(req); } catch { /* already logged out is fine */ }
  if (claims && claims.sub) {
    if (body.scope === "local" && claims.session_id) {
      await c.db.queryReturning(
        `UPDATE auth.refresh_tokens SET revoked = true, revoked_at = now() ` +
        `WHERE user_id = ${c.db.lit(claims.sub)} AND session_id = ${c.db.lit(claims.session_id)} RETURNING id`);
    } else {
      await c.db.queryReturning(
        `UPDATE auth.refresh_tokens SET revoked = true, revoked_at = now() WHERE user_id = ${c.db.lit(claims.sub)} RETURNING id`);
    }
  }
  return { status: 200 };
}

// ---------- TOTP (RFC 6238) ----------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(buf) {
  let bits = 0, value = 0, out = "";
  for (const byte of buf) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  let bits = 0, value = 0;
  const bytes = [];
  for (const ch of String(str).toUpperCase().replace(/=+$/, "")) {
    const idx = B32.indexOf(ch);
    if (idx === -1) throw new Error("bad base32");
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(bytes);
}
function totpCode(secretB32, counter) {
  const key = base32Decode(secretB32);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hmac = crypto.createHmac("sha1", key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary = ((hmac[offset] & 0x7f) << 24) | (hmac[offset + 1] << 16) | (hmac[offset + 2] << 8) | hmac[offset + 3];
  return String(binary % 1000000).padStart(6, "0");
}
// Returns the matched counter (for replay blocking) or -1.
function totpVerify(secretB32, code) {
  const given = String(code || "").trim();
  if (!/^\d{6}$/.test(given)) return -1;
  const counter = Math.floor(Date.now() / 30000);
  for (const delta of [-1, 0, 1]) {
    const expected = totpCode(secretB32, counter + delta);
    if (crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(given))) return counter + delta;
  }
  return -1;
}
// MFA secrets encrypted at rest with a key derived from the JWT secret.
function mfaKey(c) { return crypto.createHash("sha256").update(secret(c) + ":mfa").digest(); }
function encryptSecret(c, plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", mfaKey(c), iv);
  const enc = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return "enc:v1:" + iv.toString("base64url") + ":" + cipher.getAuthTag().toString("base64url") + ":" + enc.toString("base64url");
}
function decryptSecret(c, stored) {
  if (!String(stored).startsWith("enc:v1:")) return stored;
  const [, , iv, tag, enc] = String(stored).split(":");
  const decipher = crypto.createDecipheriv("aes-256-gcm", mfaKey(c), Buffer.from(iv, "base64url"));
  decipher.setAuthTag(Buffer.from(tag, "base64url"));
  return Buffer.concat([decipher.update(Buffer.from(enc, "base64url")), decipher.final()]).toString("utf8");
}

// ---------- route handlers ----------
async function handleSignup(c, req, res, legacy) {
  const body = await c.readJson(req);
  const r = await signup(c, body, clientIp(req));
  if (r.error) {
    // Legacy register kept 409 for duplicates; v1 uses 422.
    const status = legacy && r.errorCode === "user_already_exists" ? 409 : r.status;
    return authError(res, c, legacy, status, r.errorCode, r.error);
  }
  if (legacy) {
    if (r.confirmationRequired) {
      return c.send(res, 201, { ok: true, user: { id: r.user.id, email: r.user.email, role: r.user.role }, confirmation_required: true });
    }
    const s = r.session;
    return c.send(res, 201, {
      ok: true,
      user: { id: s.user.id, email: s.user.email, role: s.user.role },
      access_token: s.access_token, refresh_token: s.refresh_token,
      token_type: s.token_type, expires_in: s.expires_in,
    });
  }
  if (r.obfuscated) return c.send(res, 200, r.obfuscated);
  if (r.confirmationRequired) {
    const out = publicUser(r.user);
    if (devLinks(c)) out.action_link = r.actionLink;
    return c.send(res, 200, out);
  }
  return c.send(res, 200, r.session);
}

async function handleLogin(c, req, res, legacy) {
  const body = await c.readJson(req);
  const r = await passwordLogin(c, body, clientIp(req));
  if (r.error) return authError(res, c, legacy, r.status, r.errorCode, r.error);
  if (legacy) {
    const s = r.session;
    return c.send(res, 200, {
      ok: true,
      user: { id: s.user.id, email: s.user.email, role: s.user.role },
      access_token: s.access_token, refresh_token: s.refresh_token,
      token_type: s.token_type, expires_in: s.expires_in,
    });
  }
  return c.send(res, 200, r.session);
}

async function handleRefresh(c, req, res, legacy, body) {
  const r = await refreshSession(c, body || (await c.readJson(req)));
  if (r.error) return authError(res, c, legacy, r.status, r.errorCode, r.error);
  if (legacy) {
    const s = r.session;
    return c.send(res, 200, {
      ok: true, access_token: s.access_token, refresh_token: s.refresh_token,
      token_type: s.token_type, expires_in: s.expires_in,
    });
  }
  return c.send(res, 200, r.session);
}

async function handleToken(c, req, res, url) {
  const grant = url.searchParams.get("grant_type") || "";
  const body = await c.readJson(req);
  if (grant === "password") {
    const r = await passwordLogin(c, body, clientIp(req));
    if (r.error) return v1Error(res, c, r.status, r.errorCode, r.error);
    return c.send(res, 200, r.session);
  }
  if (grant === "refresh_token") return handleRefresh(c, req, res, false, body);
  return v1Error(res, c, 400, "unsupported_grant_type", "unsupported grant_type: " + grant);
}

async function handleRecover(c, req, res) {
  const body = await c.readJson(req);
  const email = String(body.email || "").trim().toLowerCase();
  // Generic answer either way — no account enumeration.
  const out = {};
  if (email && EMAIL_RE.test(email) && !rateLimited(clientIp(req), "recover", email)) {
    const user = await getUserByEmail(c, email);
    if (user && !isBanned(user)) {
      const link = await sendActionMail(c, user, "recovery", "recovery");
      if (devLinks(c)) out.action_link = link;
    }
  }
  return c.send(res, 200, out);
}

async function handleOtp(c, req, res) {
  const body = await c.readJson(req);
  const email = String(body.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return v1Error(res, c, 400, "validation_failed", "valid email required");
  const out = {};
  if (!rateLimited(clientIp(req), "otp", email)) {
    let user = await getUserByEmail(c, email);
    if (!user && body.create_user !== false) {
      const rows = await c.db.queryReturning(
        `INSERT INTO auth.users (email, password_hash, role, user_metadata, app_metadata) ` +
        `VALUES (${c.db.lit(email)}, NULL, 'authenticated', ` +
        `${c.db.lit(JSON.stringify(body.data || body.user_metadata || {}))}::jsonb, ` +
        `${c.db.lit(JSON.stringify({ provider: "email", providers: ["email"] }))}::jsonb) RETURNING ${USER_COLS}`);
      user = rows[0];
    }
    if (user && !isBanned(user)) {
      const link = await sendActionMail(c, user, "magiclink", "magiclink", { code: true });
      if (devLinks(c)) out.action_link = link;
    }
  }
  // Same generic 200 whether the account existed, was created, or not.
  return c.send(res, 200, out);
}

const VERIFY_TYPES = {
  signup: "confirmation", confirmation: "confirmation", email: "magiclink",
  magiclink: "magiclink", recovery: "recovery", email_change: "email_change",
};
async function handleVerify(c, req, res, url) {
  const body = req.method === "POST" ? await c.readJson(req) : {};
  const type = String(body.type || url.searchParams.get("type") || "");
  const purpose = VERIFY_TYPES[type];
  if (!purpose) return v1Error(res, c, 400, "validation_failed", "unsupported verify type: " + type);
  const tokenHashRaw = String(body.token_hash || url.searchParams.get("token_hash") || "");
  const code = String(body.token || "");
  const email = String(body.email || "").trim().toLowerCase();
  if (rateLimited(clientIp(req), "verify", email || type)) {
    return v1Error(res, c, 429, "over_request_rate_limit", "too many attempts, try again later");
  }
  let hash;
  if (tokenHashRaw) {
    hash = sha256hex(tokenHashRaw);
  } else if (code && email) {
    const u = await getUserByEmail(c, email);
    if (!u) return v1Error(res, c, 401, "otp_expired", "token is invalid or expired");
    hash = sha256hex(`${u.id}:${purpose}:${code.trim()}`);
  } else {
    return v1Error(res, c, 400, "validation_failed", "token_hash, or email + token, required");
  }
  // Single-use: claim the token atomically.
  const claimed = await c.db.queryReturning(
    `UPDATE auth.one_time_tokens SET used_at = now() ` +
    `WHERE token_hash = ${c.db.lit(hash)} AND purpose = ${c.db.lit(purpose)} ` +
    `AND used_at IS NULL AND expires_at > now() RETURNING user_id, new_email`);
  if (!claimed.length) return v1Error(res, c, 401, "otp_expired", "token is invalid or expired");
  let user = await getUserById(c, claimed[0].user_id);
  if (!user) return v1Error(res, c, 401, "user_not_found", "user not found");
  if (isBanned(user)) return v1Error(res, c, 403, "user_banned", "user is banned");
  if (purpose === "confirmation" || purpose === "magiclink") {
    const rows = await c.db.queryReturning(
      `UPDATE auth.users SET email_confirmed_at = COALESCE(email_confirmed_at, now()), updated_at = now() ` +
      `WHERE id = ${c.db.lit(user.id)} RETURNING ${USER_COLS}`);
    user = rows[0];
  } else if (purpose === "email_change" && claimed[0].new_email) {
    const clash = await getUserByEmail(c, claimed[0].new_email);
    if (clash && clash.id !== user.id) {
      return v1Error(res, c, 422, "email_exists", "email already registered");
    }
    const rows = await c.db.queryReturning(
      `UPDATE auth.users SET email = ${c.db.lit(claimed[0].new_email)}, email_confirmed_at = now(), ` +
      `is_anonymous = false, updated_at = now() WHERE id = ${c.db.lit(user.id)} RETURNING ${USER_COLS}`);
    user = rows[0];
  }
  await touchSignIn(c, user.id);
  return c.send(res, 200, await sessionResponse(c, user));
}

async function handleGetUser(c, req, res, legacy) {
  const claims = c.requireAuth(req);
  if (legacy) {
    return c.send(res, 200, { ok: true, user: { id: claims.sub, email: claims.email, role: claims.role } });
  }
  const user = claims.sub ? await getUserById(c, claims.sub) : null;
  if (!user) return v1Error(res, c, 401, "user_not_found", "user not found");
  return c.send(res, 200, publicUser(user));
}

async function handleUpdateUser(c, req, res) {
  const claims = c.requireAuth(req);
  const user = claims.sub ? await getUserById(c, claims.sub) : null;
  if (!user) return v1Error(res, c, 401, "user_not_found", "user not found");
  const body = await c.readJson(req);
  const sets = [];
  if (body.password !== undefined) {
    if (!isStrongPassword(String(body.password))) {
      return v1Error(res, c, 400, "weak_password", WEAK_PW_MSG);
    }
    sets.push(`password_hash = ${c.db.lit(hashPassword(String(body.password)))}`);
  }
  const meta = body.data !== undefined ? body.data : body.user_metadata;
  if (meta !== undefined) {
    if (!meta || typeof meta !== "object" || Array.isArray(meta)) {
      return v1Error(res, c, 400, "validation_failed", "user_metadata must be an object");
    }
    sets.push(`user_metadata = ${c.db.lit(JSON.stringify({ ...(user.user_metadata || {}), ...meta }))}::jsonb`);
  }
  if (body.phone !== undefined) sets.push(`phone = ${c.db.lit(body.phone ? String(body.phone) : null)}`);
  let emailChangeSent = false;
  if (body.email !== undefined) {
    const newEmail = String(body.email).trim().toLowerCase();
    if (!EMAIL_RE.test(newEmail)) return v1Error(res, c, 400, "validation_failed", "valid email required");
    if (newEmail !== (user.email || "")) {
      const clash = await getUserByEmail(c, newEmail);
      if (clash && clash.id !== user.id) return v1Error(res, c, 422, "email_exists", "email already registered");
      if (user.is_anonymous && !confirmRequired(c)) {
        // Converting an anonymous account: apply immediately.
        sets.push(`email = ${c.db.lit(newEmail)}`, `email_confirmed_at = now()`, `is_anonymous = false`);
      } else {
        // Real email change: confirm via emailed token before it applies.
        await sendActionMail(c, user, "email_change", "email_change", { to: newEmail, newEmail });
        emailChangeSent = true;
      }
    }
  }
  let updated = user;
  if (sets.length) {
    const rows = await c.db.queryReturning(
      `UPDATE auth.users SET ${sets.join(", ")}, updated_at = now() WHERE id = ${c.db.lit(user.id)} RETURNING ${USER_COLS}`);
    updated = rows[0];
  }
  const out = publicUser(updated);
  if (emailChangeSent) out.email_change_sent_at = new Date().toISOString();
  return c.send(res, 200, out);
}

// ---------- admin (service_role only) ----------
function parseBanDuration(v) {
  if (v === undefined) return undefined;
  if (v === null || v === "none" || v === "") return null;
  const m = String(v).match(/^(\d+)([smhd])$/);
  if (!m) return undefined;
  const mult = { s: 1000, m: 60000, h: 3600000, d: 86400000 }[m[2]];
  return new Date(Date.now() + Number(m[1]) * mult).toISOString();
}
async function handleAdmin(c, req, res, rest, url) {
  c.requireAuth(req, ["service_role"]); // throws 401/403 with .status
  if (rest.length === 1 && req.method === "GET") {
    const page = Math.max(1, Number(url.searchParams.get("page")) || 1);
    const perPage = Math.min(1000, Math.max(1, Number(url.searchParams.get("per_page")) || 50));
    const rows = await c.db.query(
      `SELECT ${USER_COLS} FROM auth.users ORDER BY created_at LIMIT ${perPage} OFFSET ${(page - 1) * perPage}`);
    const total = await c.db.query(`SELECT count(*)::int AS n FROM auth.users`);
    return c.send(res, 200, { users: rows.map(publicUser), total: total[0].n, page, per_page: perPage });
  }
  if (rest.length === 1 && req.method === "POST") {
    const body = await c.readJson(req);
    const email = body.email ? String(body.email).trim().toLowerCase() : null;
    if (email && !EMAIL_RE.test(email)) return v1Error(res, c, 400, "validation_failed", "valid email required");
    if (body.password !== undefined && !isStrongPassword(String(body.password))) {
      return v1Error(res, c, 400, "weak_password", WEAK_PW_MSG);
    }
    if (email && (await getUserByEmail(c, email))) {
      return v1Error(res, c, 422, "email_exists", "email already registered");
    }
    const bannedUntil = parseBanDuration(body.ban_duration);
    const rows = await c.db.queryReturning(
      `INSERT INTO auth.users (email, password_hash, role, user_metadata, app_metadata, email_confirmed_at, phone, banned_until, is_anonymous) ` +
      `VALUES (${c.db.lit(email)}, ${c.db.lit(body.password ? hashPassword(String(body.password)) : null)}, ` +
      `${c.db.lit(body.role ? String(body.role) : "authenticated")}, ` +
      `${c.db.lit(JSON.stringify(body.user_metadata || {}))}::jsonb, ` +
      `${c.db.lit(JSON.stringify(body.app_metadata || { provider: "email", providers: ["email"] }))}::jsonb, ` +
      `${body.email_confirm ? "now()" : "NULL"}, ${c.db.lit(body.phone ? String(body.phone) : null)}, ` +
      `${c.db.lit(bannedUntil === undefined ? null : bannedUntil)}, ${email ? "false" : "true"}) RETURNING ${USER_COLS}`);
    const user = rows[0];
    if (email && !body.email_confirm) await sendActionMail(c, user, "confirmation", "signup");
    return c.send(res, 200, publicUser(user));
  }
  if (rest.length === 2) {
    const id = rest[1];
    const user = await getUserById(c, id);
    if (!user) return v1Error(res, c, 404, "user_not_found", "user not found");
    if (req.method === "GET") return c.send(res, 200, publicUser(user));
    if (req.method === "DELETE") {
      await c.db.queryReturning(`DELETE FROM auth.users WHERE id = ${c.db.lit(id)} RETURNING id`);
      return c.send(res, 200, publicUser(user));
    }
    if (req.method === "PUT") {
      const body = await c.readJson(req);
      const sets = [];
      if (body.email !== undefined) {
        const email = body.email ? String(body.email).trim().toLowerCase() : null;
        if (email && !EMAIL_RE.test(email)) return v1Error(res, c, 400, "validation_failed", "valid email required");
        if (email) {
          const clash = await getUserByEmail(c, email);
          if (clash && clash.id !== id) return v1Error(res, c, 422, "email_exists", "email already registered");
        }
        sets.push(`email = ${c.db.lit(email)}`);
      }
      if (body.password !== undefined) {
        if (!isStrongPassword(String(body.password))) return v1Error(res, c, 400, "weak_password", WEAK_PW_MSG);
        sets.push(`password_hash = ${c.db.lit(hashPassword(String(body.password)))}`);
      }
      if (body.user_metadata !== undefined) sets.push(`user_metadata = ${c.db.lit(JSON.stringify(body.user_metadata || {}))}::jsonb`);
      if (body.app_metadata !== undefined) sets.push(`app_metadata = ${c.db.lit(JSON.stringify(body.app_metadata || {}))}::jsonb`);
      if (body.role !== undefined) sets.push(`role = ${c.db.lit(String(body.role))}`);
      if (body.phone !== undefined) sets.push(`phone = ${c.db.lit(body.phone ? String(body.phone) : null)}`);
      if (body.email_confirm === true) sets.push(`email_confirmed_at = COALESCE(email_confirmed_at, now())`);
      if (body.banned_until !== undefined) sets.push(`banned_until = ${c.db.lit(body.banned_until || null)}`);
      const bannedUntil = parseBanDuration(body.ban_duration);
      if (bannedUntil !== undefined) sets.push(`banned_until = ${c.db.lit(bannedUntil)}`);
      if (!sets.length) return c.send(res, 200, publicUser(user));
      const rows = await c.db.queryReturning(
        `UPDATE auth.users SET ${sets.join(", ")}, updated_at = now() WHERE id = ${c.db.lit(id)} RETURNING ${USER_COLS}`);
      return c.send(res, 200, publicUser(rows[0]));
    }
  }
  return v1Error(res, c, 404, "not_found", "unknown admin route");
}

// ---------- MFA factors ----------
async function handleFactors(c, req, res, rest) {
  const claims = c.requireAuth(req);
  const user = claims.sub ? await getUserById(c, claims.sub) : null;
  if (!user) return v1Error(res, c, 401, "user_not_found", "user not found");
  if (rest.length === 1 && req.method === "GET") {
    const rows = await c.db.query(
      `SELECT id, factor_type, friendly_name, verified_at, created_at, updated_at ` +
      `FROM auth.mfa_factors WHERE user_id = ${c.db.lit(user.id)} ORDER BY created_at`);
    return c.send(res, 200, {
      all: rows.map((f) => ({
        id: f.id, factor_type: f.factor_type, friendly_name: f.friendly_name || "",
        status: f.verified_at ? "verified" : "unverified",
        created_at: f.created_at, updated_at: f.updated_at,
      })),
      totp: rows.filter((f) => f.factor_type === "totp" && f.verified_at).map((f) => ({ id: f.id })),
    });
  }
  if (rest.length === 1 && req.method === "POST") {
    const body = await c.readJson(req);
    if (body.factor_type && body.factor_type !== "totp") {
      return v1Error(res, c, 400, "validation_failed", "only totp factors are supported");
    }
    const secretB32 = base32Encode(crypto.randomBytes(20));
    const rows = await c.db.queryReturning(
      `INSERT INTO auth.mfa_factors (user_id, factor_type, friendly_name, secret) ` +
      `VALUES (${c.db.lit(user.id)}, 'totp', ${c.db.lit(body.friendly_name ? String(body.friendly_name) : null)}, ` +
      `${c.db.lit(encryptSecret(c, secretB32))}) RETURNING id, created_at`);
    const label = encodeURIComponent("FrancoBase:" + (user.email || user.id));
    const uri = `otpauth://totp/${label}?secret=${secretB32}&issuer=FrancoBase&algorithm=SHA1&digits=6&period=30`;
    return c.send(res, 200, {
      id: rows[0].id, type: "totp", factor_type: "totp",
      friendly_name: body.friendly_name || "", status: "unverified",
      totp: { secret: secretB32, uri },
    });
  }
  if (rest.length >= 2) {
    const factorId = rest[1];
    if (!UUID_RE.test(factorId)) return v1Error(res, c, 404, "mfa_factor_not_found", "factor not found");
    const rows = await c.db.query(
      `SELECT id, secret, verified_at, last_used_counter FROM auth.mfa_factors ` +
      `WHERE id = ${c.db.lit(factorId)} AND user_id = ${c.db.lit(user.id)}`);
    if (!rows.length) return v1Error(res, c, 404, "mfa_factor_not_found", "factor not found");
    const factor = rows[0];
    if (rest.length === 2 && req.method === "DELETE") {
      await c.db.queryReturning(`DELETE FROM auth.mfa_factors WHERE id = ${c.db.lit(factorId)} RETURNING id`);
      return c.send(res, 200, { id: factorId });
    }
    if (rest.length === 3 && rest[2] === "challenge" && req.method === "POST") {
      return c.send(res, 200, {
        id: crypto.randomUUID(), type: "totp",
        expires_at: Math.floor(Date.now() / 1000) + 300,
      });
    }
    if (rest.length === 3 && rest[2] === "verify" && req.method === "POST") {
      const body = await c.readJson(req);
      if (rateLimited(clientIp(req), "mfa-verify", user.id)) {
        return v1Error(res, c, 429, "over_request_rate_limit", "too many attempts, try again later");
      }
      const counter = totpVerify(decryptSecret(c, factor.secret), body.code);
      if (counter === -1 || (factor.last_used_counter !== null && counter <= Number(factor.last_used_counter))) {
        return v1Error(res, c, 422, "mfa_verification_failed", "invalid TOTP code");
      }
      await c.db.queryReturning(
        `UPDATE auth.mfa_factors SET verified_at = COALESCE(verified_at, now()), ` +
        `last_used_counter = ${counter}, updated_at = now() WHERE id = ${c.db.lit(factorId)} RETURNING id`);
      // Step up to aal2 with a fresh session.
      return c.send(res, 200, await sessionResponse(c, user, { aal: "aal2", session_id: claims.session_id }));
    }
  }
  return v1Error(res, c, 404, "not_found", "unknown factors route");
}


// ---------- OAuth (Google/GitHub/Discord, GoTrue-compatible) ----------
// GET /auth/v1/authorize?provider=<p>&redirect_to=<url>  -> 302 provider
// GET /auth/v1/callback?code=..&state=.. -> 302 redirect_to#access_token=..
// Env per provider: FB_<P>_CLIENT_ID / FB_<P>_CLIENT_SECRET (disabled
// without both). FB_AUTH_REDIRECT_ALLOWLIST = comma URL prefixes;
// redirect_to must match one or FB_SITE_URL (open-redirect protection).
// State HMAC-signed, 10-min expiry, stateless. Google id_token verified
// via tokeninfo; GitHub/Discord via their user APIs (verified email only).
// FB_<P>_TOKEN_URL etc. override endpoints (tests).
const OAUTH_PROVIDERS = {
  google: {
    authUrl: (c) => c.env.FB_GOOGLE_AUTH_URL || "https://accounts.google.com/o/oauth2/v2/auth",
    scope: "openid email profile",
    extra: { access_type: "online", prompt: "select_account" },
  },
  github: {
    authUrl: (c) => c.env.FB_GITHUB_AUTH_URL || "https://github.com/login/oauth/authorize",
    scope: "read:user user:email",
    extra: {},
  },
  discord: {
    authUrl: (c) => c.env.FB_DISCORD_AUTH_URL || "https://discord.com/oauth2/authorize",
    scope: "identify email",
    extra: {},
  },
};
function oauthCreds(c, provider) {
  const P = provider.toUpperCase();
  const id = c.env[`FB_${P}_CLIENT_ID`], secret = c.env[`FB_${P}_CLIENT_SECRET`];
  return id && secret ? { id, secret } : null;
}
function oauthRedirectAllowed(c, redirectTo) {
  const fallback = siteUrl(c) + "/dashboard";
  if (!redirectTo) return fallback;
  let u; try { u = new URL(redirectTo); } catch { return fallback; }
  if (!/^https?:$/.test(u.protocol)) return fallback;
  const allow = String(c.env.FB_AUTH_REDIRECT_ALLOWLIST || "")
    .split(",").map((x) => x.trim()).filter(Boolean);
  const site = siteUrl(c);
  if (redirectTo.startsWith(site + "/") || redirectTo === site) return redirectTo;
  if (allow.some((a) => redirectTo.startsWith(a))) return redirectTo;
  return fallback;
}
function oauthState(c, provider, redirectTo) {
  const payload = Buffer.from(JSON.stringify({
    p: provider, r: redirectTo, n: crypto.randomBytes(12).toString("hex"),
    exp: Math.floor(Date.now() / 1000) + 600,
  })).toString("base64url");
  const sig = crypto.createHmac("sha256", secret(c)).update(payload).digest("base64url");
  return payload + "." + sig;
}
function oauthStateVerify(c, state) {
  const [payload, sig] = String(state || "").split(".");
  if (!payload || !sig) return null;
  const expect = crypto.createHmac("sha256", secret(c)).update(payload).digest("base64url");
  const a = Buffer.from(sig), b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const d = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (!d.exp || d.exp < Math.floor(Date.now() / 1000)) return null;
    return d;
  } catch { return null; }
}
function redirect302(res, location) {
  res.writeHead(302, { Location: location, "Cache-Control": "no-store" });
  res.end();
}
async function handleAuthorize(c, req, res, url) {
  const provider = url.searchParams.get("provider") || "";
  const cfg = OAUTH_PROVIDERS[provider];
  if (!cfg) return v1Error(res, c, 400, "validation_failed", "unsupported provider: " + provider);
  const creds = oauthCreds(c, provider);
  if (!creds) return v1Error(res, c, 400, "provider_disabled", provider + " provider is not enabled");
  const redirectTo = oauthRedirectAllowed(c, url.searchParams.get("redirect_to"));
  const authUrl = new URL(cfg.authUrl(c));
  authUrl.searchParams.set("client_id", creds.id);
  authUrl.searchParams.set("redirect_uri", siteUrl(c) + "/auth/v1/callback");
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("scope", cfg.scope);
  authUrl.searchParams.set("state", oauthState(c, provider, redirectTo));
  for (const [k, v] of Object.entries(cfg.extra)) authUrl.searchParams.set(k, v);
  return redirect302(res, authUrl.toString());
}
// Returns {email, sub, name, picture} or throws Error with user-safe msg.
async function oauthProfile(c, provider, code, creds) {
  const redirectUri = siteUrl(c) + "/auth/v1/callback";
  if (provider === "google") {
    const tokenRes = await fetch(c.env.FB_GOOGLE_TOKEN_URL || "https://oauth2.googleapis.com/token", {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ code, client_id: creds.id, client_secret: creds.secret,
        redirect_uri: redirectUri, grant_type: "authorization_code" }),
    });
    const tok = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tok.id_token) throw new Error("google token exchange failed");
    const infoRes = await fetch(
      (c.env.FB_GOOGLE_TOKENINFO_URL || "https://oauth2.googleapis.com/tokeninfo") +
      "?id_token=" + encodeURIComponent(tok.id_token));
    const claims = await infoRes.json().catch(() => ({}));
    if (!infoRes.ok) throw new Error("google id_token verification failed");
    if (claims.aud !== creds.id) throw new Error("id_token audience mismatch");
    if (!["accounts.google.com", "https://accounts.google.com"].includes(claims.iss))
      throw new Error("id_token issuer mismatch");
    if (!claims.exp || Number(claims.exp) < Math.floor(Date.now() / 1000))
      throw new Error("id_token expired");
    if (String(claims.email_verified) !== "true") throw new Error("google email not verified");
    return { email: claims.email, sub: String(claims.sub || ""), name: claims.name, picture: claims.picture };
  }
  if (provider === "github") {
    const tokenRes = await fetch(c.env.FB_GITHUB_TOKEN_URL || "https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ code, client_id: creds.id, client_secret: creds.secret, redirect_uri: redirectUri }),
    });
    const tok = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tok.access_token) throw new Error("github token exchange failed");
    const api = c.env.FB_GITHUB_API_URL || "https://api.github.com";
    const gh = { Authorization: "Bearer " + tok.access_token, Accept: "application/vnd.github+json", "User-Agent": "FrancoBase" };
    const userRes = await fetch(api + "/user", { headers: gh });
    const ghUser = await userRes.json().catch(() => ({}));
    if (!userRes.ok || !ghUser.id) throw new Error("github user fetch failed");
    const emailsRes = await fetch(api + "/user/emails", { headers: gh });
    const emails = await emailsRes.json().catch(() => []);
    const primary = Array.isArray(emails)
      ? emails.find((e) => e.primary && e.verified) || emails.find((e) => e.verified) : null;
    if (!primary) throw new Error("github email not verified");
    return { email: primary.email, sub: String(ghUser.id), name: ghUser.name || ghUser.login, picture: ghUser.avatar_url };
  }
  if (provider === "discord") {
    const tokenRes = await fetch(c.env.FB_DISCORD_TOKEN_URL || "https://discord.com/api/oauth2/token", {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ code, client_id: creds.id, client_secret: creds.secret,
        redirect_uri: redirectUri, grant_type: "authorization_code" }),
    });
    const tok = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tok.access_token) throw new Error("discord token exchange failed");
    const api = c.env.FB_DISCORD_API_URL || "https://discord.com/api";
    const userRes = await fetch(api + "/users/@me", { headers: { Authorization: "Bearer " + tok.access_token } });
    const dUser = await userRes.json().catch(() => ({}));
    if (!userRes.ok || !dUser.id) throw new Error("discord user fetch failed");
    if (!dUser.verified || !dUser.email) throw new Error("discord email not verified");
    return { email: dUser.email, sub: String(dUser.id),
      name: dUser.global_name || dUser.username,
      picture: dUser.avatar ? `https://cdn.discordapp.com/avatars/${dUser.id}/${dUser.avatar}.png` : undefined };
  }
  throw new Error("unsupported provider");
}
async function handleOAuthCallback(c, req, res, url) {
  const st = oauthStateVerify(c, url.searchParams.get("state"));
  const fail = (msg) => {
    const base = st ? oauthRedirectAllowed(c, st.r) : siteUrl(c) + "/dashboard";
    return redirect302(res, base + "#error=server_error&error_description=" + encodeURIComponent(msg));
  };
  const code = url.searchParams.get("code");
  if (!code || !st || !OAUTH_PROVIDERS[st.p]) return fail("invalid oauth state");
  const provider = st.p;
  const creds = oauthCreds(c, provider);
  if (!creds) return fail(provider + " provider is not enabled");
  let profile;
  try { profile = await oauthProfile(c, provider, code, creds); }
  catch (e) { return fail(e.message || "oauth failed"); }
  const email = String(profile.email || "").trim().toLowerCase();
  if (!EMAIL_RE.test(email)) return fail(provider + " email not verified");
  let user = null;
  const idRows = await c.db.query(
    `SELECT user_id FROM auth.identities WHERE provider = ${c.db.lit(provider)} AND provider_id = ${c.db.lit(profile.sub)}`).catch(() => []);
  if (idRows[0]) user = await getUserById(c, idRows[0].user_id);
  if (!user) user = await getUserByEmail(c, email);
  const userProfile = { full_name: profile.name || undefined, avatar_url: profile.picture || undefined };
  if (!user) {
    const rows = await c.db.queryReturning(
      `INSERT INTO auth.users (email, password_hash, role, user_metadata, app_metadata, email_confirmed_at) ` +
      `VALUES (${c.db.lit(email)}, NULL, 'authenticated', ` +
      `${c.db.lit(JSON.stringify(userProfile))}::jsonb, ` +
      `${c.db.lit(JSON.stringify({ provider, providers: [provider] }))}::jsonb, now()) RETURNING ${USER_COLS}`);
    user = rows[0];
  } else {
    if (isBanned(user)) return fail("user is banned");
    const providers = Array.from(new Set([...(user.app_metadata?.providers || ["email"]), provider]));
    const appMeta = { ...(user.app_metadata || {}), provider, providers };
    const rows = await c.db.queryReturning(
      `UPDATE auth.users SET app_metadata = ${c.db.lit(JSON.stringify(appMeta))}::jsonb, ` +
      `email_confirmed_at = COALESCE(email_confirmed_at, now()), updated_at = now() ` +
      `WHERE id = ${c.db.lit(user.id)} RETURNING ${USER_COLS}`);
    user = rows[0] || user;
  }
  await c.db.queryReturning(
    `INSERT INTO auth.identities (user_id, provider, provider_id, identity_data) VALUES ` +
    `(${c.db.lit(user.id)}, ${c.db.lit(provider)}, ${c.db.lit(profile.sub)}, ` +
    `${c.db.lit(JSON.stringify({ email, email_verified: true, name: profile.name || null, picture: profile.picture || null }))}::jsonb) ` +
    `ON CONFLICT (provider, provider_id) DO UPDATE SET identity_data = EXCLUDED.identity_data, updated_at = now() RETURNING id`
  ).catch(() => []);
  await touchSignIn(c, user.id);
  const session = await sessionResponse(c, user);
  const frag = new URLSearchParams({
    access_token: session.access_token, refresh_token: session.refresh_token,
    expires_in: String(session.expires_in), expires_at: String(session.expires_at),
    token_type: "bearer", provider_token: "", type: "signup",
  });
  return redirect302(res, oauthRedirectAllowed(c, st.r) + "#" + frag.toString());
}

// ---------- router ----------
// parts = url.pathname.split("/").filter(Boolean), e.g. ["auth","v1","token"].
// Returns true when the request was handled (including 404s under /auth),
// false when it is not an auth route at all.
async function handle(req, res, parts, url, helpers) {
  if (!parts || parts[0] !== "auth") return false;
  const c = ctx(helpers);
  const rest = parts[1] === "v1" ? parts.slice(2) : parts.slice(1);
  const legacy = parts[1] !== "v1";
  try {
    if (req.method === "POST" && rest[0] === "register" && rest.length === 1) await handleSignup(c, req, res, true);
    else if (req.method === "POST" && rest[0] === "signup" && rest.length === 1) await handleSignup(c, req, res, legacy);
    else if (req.method === "POST" && rest[0] === "login" && rest.length === 1) await handleLogin(c, req, res, true);
    else if (req.method === "POST" && rest[0] === "token" && rest.length === 1) await handleToken(c, req, res, url);
    else if (req.method === "POST" && rest[0] === "refresh" && rest.length === 1) await handleRefresh(c, req, res, true);
    else if (req.method === "POST" && rest[0] === "logout" && rest.length === 1) {
      const body = await c.readJson(req).catch(() => ({}));
      await logout(c, req, body);
      c.send(res, 200, legacy ? { ok: true } : {});
    }
    else if (req.method === "GET" && rest[0] === "me" && rest.length === 1) await handleGetUser(c, req, res, true);
    else if (req.method === "GET" && rest[0] === "user" && rest.length === 1) await handleGetUser(c, req, res, legacy);
    else if (req.method === "PUT" && rest[0] === "user" && rest.length === 1) await handleUpdateUser(c, req, res);
    else if (req.method === "POST" && rest[0] === "recover" && rest.length === 1) await handleRecover(c, req, res);
    else if (req.method === "POST" && rest[0] === "otp" && rest.length === 1) await handleOtp(c, req, res);
    else if ((req.method === "POST" || req.method === "GET") && rest[0] === "verify" && rest.length === 1) await handleVerify(c, req, res, url);
    else if (rest[0] === "admin" && rest[1] === "users") await handleAdmin(c, req, res, rest.slice(1), url);
    else if (rest[0] === "factors") await handleFactors(c, req, res, rest);
    else if (req.method === "GET" && rest[0] === "authorize" && rest.length === 1) await handleAuthorize(c, req, res, url);
    else if (req.method === "GET" && rest[0] === "callback" && rest.length === 1) await handleOAuthCallback(c, req, res, url);
    else if (legacy) legacyError(res, c, 404, "unknown auth route");
    else v1Error(res, c, 404, "not_found", "unknown auth route");
  } catch (e) {
    if (e && e.status) {
      // requireAuth throws {status}; keep the caller's expected shape.
      if (legacy) legacyError(res, c, e.status, e.message);
      else v1Error(res, c, e.status, e.status === 403 ? "not_admin" : "unauthorized", e.message);
    } else {
      throw e; // integrator's top-level handler turns this into a 500
    }
  }
  return true;
}

module.exports = { handle, issueTokens, publicUser };
