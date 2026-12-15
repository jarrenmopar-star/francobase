// FrancoBase branching + phone OTP (2026-12-15).
//   GET/POST/DELETE /admin/branches[/:id]  Neon API proxy (service_role,
//     FB_NEON_API_KEY + FB_NEON_PROJECT_ID env; 501 until configured)
//   POST /auth/v1/otp/phone   {phone} send 6-digit code via
//     FB_SMS_WEBHOOK_URL (POST {phone, code}) or Twilio env
//     (FB_TWILIO_SID/TOKEN/FROM)
//   POST /auth/v1/verify/phone {phone, code} -> session (creates user)
"use strict";
const crypto = require("crypto");
const authLib = require("./auth");

async function handle(req, res, parts, url, helpers) {
  const { send, readJson, requireAuth, db } = helpers;
  const env = { ...(helpers.env || {}), ...process.env };
  const fail = (s, e) => { send(res, s, { ok: false, error: e }); return true; };
  try {
    if (parts[0] === "admin" && parts[1] === "branches") {
      try { requireAuth(req, ["service_role"]); }
      catch (e) { return fail(e.status || 401, e.message); }
      if (!env.FB_NEON_API_KEY || !env.FB_NEON_PROJECT_ID)
        return fail(501, "branching not configured: set FB_NEON_API_KEY + FB_NEON_PROJECT_ID");
      const base = `https://console.neon.tech/api/v2/projects/${env.FB_NEON_PROJECT_ID}/branches`;
      const headers = { Authorization: "Bearer " + env.FB_NEON_API_KEY,
        "Content-Type": "application/json" };
      let r;
      if (req.method === "GET" && parts.length === 2) r = await fetch(base, { headers });
      else if (req.method === "POST" && parts.length === 2) {
        const body = await readJson(req).catch(() => ({}));
        r = await fetch(base, { method: "POST", headers,
          body: JSON.stringify({ branch: { name: body.name || undefined,
            parent_id: body.parent_id || undefined } }) });
      } else if (req.method === "DELETE" && parts.length === 3) {
        r = await fetch(base + "/" + encodeURIComponent(parts[2]),
          { method: "DELETE", headers });
      } else return fail(405, "method not allowed");
      const data = await r.json().catch(() => ({}));
      send(res, r.ok ? 200 : 502, { ok: r.ok, branches: data.branches,
        branch: data.branch, error: r.ok ? undefined : (data.message || r.status) });
      return true;
    }
    if (parts[0] === "auth" && parts[1] === "v1" &&
        ((parts[2] === "otp" && parts[3] === "phone") ||
         (parts[2] === "verify" && parts[3] === "phone"))) {
      if (req.method !== "POST") return fail(405, "method not allowed");
      const body = await readJson(req).catch(() => ({}));
      const phone = String(body.phone || "").replace(/[^\d+]/g, "");
      if (!/^\+\d{7,15}$/.test(phone)) return fail(400, "phone must be E.164 (+1...)");
      if (parts[2] === "otp") {
        const code = String(crypto.randomInt(100000, 1000000));
        const hash = crypto.createHash("sha256").update(phone + ":" + code).digest("hex");
        await db.queryReturning(
          `INSERT INTO auth.phone_otps (phone, code_hash) VALUES (${db.lit(phone)}, ${db.lit(hash)}) ` +
          `ON CONFLICT (phone) DO UPDATE SET code_hash = EXCLUDED.code_hash, ` +
          `expires_at = now() + interval '10 minutes', attempts = 0 RETURNING phone`);
        let sent = false;
        if (env.FB_SMS_WEBHOOK_URL) {
          const r = await fetch(env.FB_SMS_WEBHOOK_URL, { method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ phone, code,
              message: `Your FrancoBase code is ${code}` }) });
          sent = r.ok;
        } else if (env.FB_TWILIO_SID && env.FB_TWILIO_TOKEN && env.FB_TWILIO_FROM) {
          const r = await fetch(
            `https://api.twilio.com/2010-04-01/Accounts/${env.FB_TWILIO_SID}/Messages.json`,
            { method: "POST",
              headers: { Authorization: "Basic " + Buffer.from(
                env.FB_TWILIO_SID + ":" + env.FB_TWILIO_TOKEN).toString("base64"),
                "Content-Type": "application/x-www-form-urlencoded" },
              body: new URLSearchParams({ To: phone, From: env.FB_TWILIO_FROM,
                Body: `Your FrancoBase code is ${code}` }) });
          sent = r.ok;
        } else {
          return fail(501, "SMS not configured: set FB_SMS_WEBHOOK_URL or Twilio env");
        }
        if (!sent) return fail(502, "SMS provider failed");
        send(res, 200, { ok: true, sent: true });
        return true;
      }
      // verify
      const code = String(body.code || "");
      const hash = crypto.createHash("sha256").update(phone + ":" + code).digest("hex");
      const rows = await db.queryReturning(
        `UPDATE auth.phone_otps SET attempts = attempts + 1 WHERE phone = ${db.lit(phone)} ` +
        `AND code_hash = ${db.lit(hash)} AND expires_at > now() AND attempts < 5 RETURNING phone`);
      if (!rows[0]) return fail(401, "invalid or expired code");
      await db.queryReturning(
        `DELETE FROM auth.phone_otps WHERE phone = ${db.lit(phone)} RETURNING phone`);
      const email = phone.replace("+", "") + "@phone.francobase.local";
      let users = await db.query(
        `SELECT * FROM auth.users WHERE lower(email) = ${db.lit(email)}`);
      if (!users[0]) {
        users = await db.queryReturning(
          `INSERT INTO auth.users (email, phone, role, email_confirmed_at, user_metadata) ` +
          `VALUES (${db.lit(email)}, ${db.lit(phone)}, 'authenticated', now(), ` +
          `${db.lit(JSON.stringify({ phone }))}::jsonb) RETURNING *`);
      }
      const tokens = await authLib.issueTokens(users[0], helpers);
      send(res, 200, { ok: true, ...tokens, user: authLib.publicUser(users[0]) });
      return true;
    }
    return false;
  } catch (e) {
    return fail(500, String(e.message || e).slice(0, 300));
  }
}

module.exports = { handle };
