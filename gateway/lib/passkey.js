// FrancoBase Passkeys / WebAuthn (2026-12-15), ES256 + RS256.
//   POST /auth/v1/passkey/register/options  (authenticated)
//   POST /auth/v1/passkey/register/verify   (authenticated)
//   POST /auth/v1/passkey/login/options     {email}
//   POST /auth/v1/passkey/login/verify      {credential} -> session
// RP id from FB_RP_ID or request host. Attestation "none" accepted
// (standard for passkeys); assertion signature fully verified.
"use strict";
const crypto = require("crypto");
const authLib = require("./auth");

// minimal CBOR decoder (maps, arrays, bytes, text, ints)
function cborDecode(buf, offset = 0, depth = 0) {
  if (depth > 32) throw new Error("CBOR nested too deeply");
  if (offset >= buf.length) throw new Error("truncated CBOR");
  const first = buf[offset++];
  const major = first >> 5;
  let len = first & 0x1f;
  if (len === 31) throw new Error("indefinite-length CBOR not supported");
  if (len === 24) { if (offset + 1 > buf.length) throw new Error("truncated CBOR"); len = buf[offset++]; }
  else if (len === 25) { if (offset + 2 > buf.length) throw new Error("truncated CBOR"); len = buf.readUInt16BE(offset); offset += 2; }
  else if (len === 26) { if (offset + 4 > buf.length) throw new Error("truncated CBOR"); len = buf.readUInt32BE(offset); offset += 4; }
  else if (len === 27) { if (offset + 8 > buf.length) throw new Error("truncated CBOR"); len = Number(buf.readBigUInt64BE(offset)); offset += 8; }
  if ((major === 2 || major === 3) && offset + len > buf.length)
    throw new Error("truncated CBOR");
  switch (major) {
    case 0: return [len, offset];
    case 1: return [-1 - len, offset];
    case 2: return [buf.subarray(offset, offset + len), offset + len];
    case 3: return [buf.toString("utf8", offset, offset + len), offset + len];
    case 4: {
      const arr = [];
      for (let i = 0; i < len; i++) { const [v, o] = cborDecode(buf, offset, depth + 1); arr.push(v); offset = o; }
      return [arr, offset];
    }
    case 5: {
      const map = new Map();
      for (let i = 0; i < len; i++) {
        const [k, o1] = cborDecode(buf, offset, depth + 1);
        const [v, o2] = cborDecode(buf, o1, depth + 1);
        map.set(k, v); offset = o2;
      }
      return [map, offset];
    }
    case 7:
      if (len === 20) return [false, offset];
      if (len === 21) return [true, offset];
      if (len === 22) return [null, offset];
      throw new Error("unsupported CBOR simple/float value");
    default: throw new Error("unsupported CBOR major " + major);
  }
}
function parseAuthData(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 37) throw new Error("authenticator data too short");
  const rpIdHash = buf.subarray(0, 32);
  const flags = buf[32];
  const signCount = buf.readUInt32BE(33);
  let offset = 37, credentialId = null, publicKeyJwk = null;
  if (flags & 0x40) { // attested credential data
    offset += 16; // AAGUID
    if (offset + 2 > buf.length) throw new Error("truncated attested credential data");
    const idLen = buf.readUInt16BE(offset); offset += 2;
    if (offset + idLen > buf.length) throw new Error("truncated credential id");
    credentialId = buf.subarray(offset, offset + idLen); offset += idLen;
    const [cose] = cborDecode(buf, offset);
    const kty = cose.get(1), alg = cose.get(3);
    if (kty === 2 && alg === -7) { // EC2 ES256
      publicKeyJwk = { kty: "EC", crv: "P-256",
        x: cose.get(-2).toString("base64url"), y: cose.get(-3).toString("base64url") };
    } else if (kty === 3 && alg === -257) { // RSA RS256
      publicKeyJwk = { kty: "RSA",
        n: cose.get(-1).toString("base64url"), e: cose.get(-2).toString("base64url") };
    } else throw new Error("unsupported credential key type/alg");
  }
  return { rpIdHash, flags, signCount, credentialId, publicKeyJwk };
}
const b64u = (s) => Buffer.from(String(s || ""), "base64url");

async function handle(req, res, parts, url, helpers) {
  if (!(parts[0] === "auth" && parts[1] === "v1" && parts[2] === "passkey")) return false;
  const { send, readJson, requireAuth, db } = helpers;
  const env = { ...(helpers.env || {}), ...process.env };
  const rpId = env.FB_RP_ID || String(req.headers.host || "localhost").split(":")[0];
  const fail = (s, e) => { send(res, s, { ok: false, error: e }); return true; };
  if (req.method !== "POST") return fail(405, "method not allowed");
  let body = {};
  try { body = await readJson(req); } catch { /* empty ok for options */ }
  const newChallenge = async (userId, purpose) => {
    const challenge = crypto.randomBytes(32).toString("base64url");
    await db.queryReturning(
      `INSERT INTO auth.passkey_challenges (challenge, user_id, purpose) VALUES ` +
      `(${db.lit(challenge)}, ${userId ? db.lit(userId) + "::uuid" : "NULL"}, ${db.lit(purpose)}) RETURNING challenge`);
    return challenge;
  };
  const takeChallenge = async (challenge, purpose) => {
    const rows = await db.queryReturning(
      `DELETE FROM auth.passkey_challenges WHERE challenge = ${db.lit(challenge)} ` +
      `AND purpose = ${db.lit(purpose)} AND expires_at > now() RETURNING user_id`);
    return rows[0] || null;
  };
  const checkClientData = (clientDataJSON, type) => {
    const cd = JSON.parse(clientDataJSON.toString("utf8"));
    if (cd.type !== type) throw new Error("bad clientData type");
    return cd;
  };
  try {
    if (parts[3] === "register" && parts[4] === "options") {
      let claims;
      try { claims = requireAuth(req, ["authenticated", "service_role"]); }
      catch (e) { return fail(e.status || 401, e.message); }
      const challenge = await newChallenge(claims.sub, "register");
      const existing = await db.query(
        `SELECT id FROM auth.passkey_credentials WHERE user_id = ${db.lit(claims.sub)}::uuid`);
      send(res, 200, { ok: true, publicKey: {
        challenge, rp: { id: rpId, name: "FrancoBase" },
        user: { id: Buffer.from(claims.sub).toString("base64url"),
          name: claims.email || claims.sub, displayName: claims.email || "user" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
        authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
        attestation: "none", timeout: 300000,
        excludeCredentials: existing.map((r) => ({ type: "public-key", id: r.id })),
      } });
      return true;
    }
    if (parts[3] === "register" && parts[4] === "verify") {
      let claims;
      try { claims = requireAuth(req, ["authenticated", "service_role"]); }
      catch (e) { return fail(e.status || 401, e.message); }
      const cred = body.credential || body;
      const clientData = b64u(cred.response?.clientDataJSON);
      const cd = checkClientData(clientData, "webauthn.create");
      const taken = await takeChallenge(cd.challenge, "register");
      if (!taken || taken.user_id !== claims.sub) return fail(400, "challenge mismatch");
      const [att] = cborDecode(b64u(cred.response?.attestationObject));
      const authData = parseAuthData(att.get("authData"));
      if (!authData.rpIdHash.equals(crypto.createHash("sha256").update(rpId).digest()))
        return fail(400, "rpId mismatch");
      if (!(authData.flags & 0x01)) return fail(400, "user presence required");
      const credId = authData.credentialId.toString("base64url");
      await db.queryReturning(
        `INSERT INTO auth.passkey_credentials (id, user_id, public_key_jwk, sign_count) VALUES ` +
        `(${db.lit(credId)}, ${db.lit(claims.sub)}::uuid, ${db.lit(JSON.stringify(authData.publicKeyJwk))}::jsonb, ` +
        `${authData.signCount}) ON CONFLICT (id) DO UPDATE SET public_key_jwk = EXCLUDED.public_key_jwk RETURNING id`);
      send(res, 200, { ok: true, credential_id: credId });
      return true;
    }
    if (parts[3] === "login" && parts[4] === "options") {
      const email = String(body.email || "").toLowerCase();
      let allow = [];
      if (email) {
        const rows = await db.query(
          `SELECT c.id FROM auth.passkey_credentials c JOIN auth.users u ON u.id = c.user_id ` +
          `WHERE lower(u.email) = ${db.lit(email)}`);
        allow = rows.map((r) => ({ type: "public-key", id: r.id }));
      }
      const challenge = await newChallenge(null, "login");
      send(res, 200, { ok: true, publicKey: { challenge, rpId,
        allowCredentials: allow, userVerification: "preferred", timeout: 300000 } });
      return true;
    }
    if (parts[3] === "login" && parts[4] === "verify") {
      const cred = body.credential || body;
      const credId = String(cred.id || "");
      const rows = await db.query(
        `SELECT c.public_key_jwk, c.sign_count, u.* FROM auth.passkey_credentials c ` +
        `JOIN auth.users u ON u.id = c.user_id WHERE c.id = ${db.lit(credId)}`);
      if (!rows[0]) return fail(401, "unknown credential");
      const clientData = b64u(cred.response?.clientDataJSON);
      const cd = checkClientData(clientData, "webauthn.get");
      if (!(await takeChallenge(cd.challenge, "login"))) return fail(400, "challenge mismatch");
      const authDataBuf = b64u(cred.response?.authenticatorData);
      const authData = parseAuthData(authDataBuf);
      if (!authData.rpIdHash.equals(crypto.createHash("sha256").update(rpId).digest()))
        return fail(400, "rpId mismatch");
      if (!(authData.flags & 0x01)) return fail(400, "user presence required");
      const signed = Buffer.concat([authDataBuf,
        crypto.createHash("sha256").update(clientData).digest()]);
      const key = crypto.createPublicKey({ key: rows[0].public_key_jwk, format: "jwk" });
      const ok = crypto.verify("sha256", signed,
        rows[0].public_key_jwk.kty === "EC" ? { key, dsaEncoding: "der" } : key,
        b64u(cred.response?.signature));
      if (!ok) return fail(401, "signature verification failed");
      await db.queryReturning(
        `UPDATE auth.passkey_credentials SET sign_count = ${authData.signCount} ` +
        `WHERE id = ${db.lit(credId)} RETURNING id`);
      const user = rows[0];
      const tokens = await authLib.issueTokens(user, helpers);
      send(res, 200, { ok: true, ...tokens, user: authLib.publicUser(user) });
      return true;
    }
    return fail(404, "unknown passkey route");
  } catch (e) {
    return fail(400, String(e.message || e).slice(0, 300));
  }
}

module.exports = { handle, cborDecode, parseAuthData };
