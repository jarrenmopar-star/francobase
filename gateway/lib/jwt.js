// FrancoBase core — JWT (HS256) sign/verify. Node stdlib only, no deps.
// Secret comes from FB_JWT_SECRET in .env. Never log tokens or the secret.
const crypto = require("crypto");

function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function sign(payload, secret, expiresInSec) {
  const header = { alg: "HS256", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);
  const body = { ...payload, iat: now };
  if (expiresInSec) body.exp = now + expiresInSec;
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(body));
  const sig = crypto.createHmac("sha256", secret).update(h + "." + p).digest();
  return h + "." + p + "." + b64url(sig);
}

// Returns decoded payload or throws Error("...") with a safe message.
function verify(token, secret) {
  if (typeof token !== "string") throw new Error("missing token");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("malformed token");
  const [h, p, s] = parts;
  let header;
  try { header = JSON.parse(Buffer.from(h, "base64url").toString("utf8")); }
  catch { throw new Error("malformed header"); }
  if (!header || header.alg !== "HS256") throw new Error("unsupported alg");
  const expected = crypto.createHmac("sha256", secret).update(h + "." + p).digest();
  const given = Buffer.from(s, "base64url");
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw new Error("bad signature");
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8"));
  } catch {
    throw new Error("malformed payload");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new Error("malformed payload");
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.exp !== undefined) {
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) throw new Error("malformed exp");
    if (nowSec > payload.exp) throw new Error("token expired");
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) throw new Error("malformed nbf");
    if (nowSec < payload.nbf) throw new Error("token not yet valid");
  }
  return payload;
}

module.exports = { sign, verify };
