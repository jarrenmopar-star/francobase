"use strict";
// Auth config audit: statically checks the auth-related environment
// (FB_SITE_URL, FB_AUTH_*, OAuth provider credentials and endpoint
// overrides, FB_RP_ID) BEFORE deploy, the same way preflight checks
// secrets/CORS. It exists because several auth knobs are test/dev
// affordances that become account-takeover holes if they reach
// production:
//
// - FB_AUTH_DEV_LINKS=1 echoes magic-link/recovery/confirmation
//   action_link values in API responses (auth.js devLinks()).
// - FB_AUTH_REDIRECT_ALLOWLIST entries are matched with a raw string
//   prefix (redirectTo.startsWith(entry)), and OAuth tokens return in
//   the redirect fragment. A bare-origin entry such as
//   "https://app.example.com" therefore also matches
//   "https://app.example.com.evil.com/..." and
//   "https://app.example.com@evil.com/...".
// - FB_<P>_TOKEN_URL / _AUTH_URL / _API_URL overrides exist for tests,
//   but the token exchange POSTs client_secret to the token URL, so a
//   leftover override sends the secret (and the auth code) wherever it
//   points.
// - An unset FB_SITE_URL silently defaults to the hosted relay domain,
//   so a self-hoster's confirmation/recovery links point at someone
//   else's site.
//
// Secret-safety contract (same as preflight): problem messages name
// variables and allowlist indexes only — env VALUES are never copied
// into problems, reports, or errors, so output is safe to paste into an
// issue or chat. Pure functions, no I/O, zero dependencies.

const MAX_PROBLEMS = 100;
const PLACEHOLDER_MARKERS = [
  "change-me", "changeme", "placeholder", "example", "your-",
  "todo", "xxxx", "password123", "letmein", "default",
];

// Official OAuth endpoint hosts per override variable. The defaults in
// auth.js are the only hosts a production override may point at.
const PROVIDERS = [
  {
    name: "google",
    endpoints: {
      FB_GOOGLE_AUTH_URL: "accounts.google.com",
      FB_GOOGLE_TOKEN_URL: "oauth2.googleapis.com",
      FB_GOOGLE_TOKENINFO_URL: "oauth2.googleapis.com",
    },
  },
  {
    name: "github",
    endpoints: {
      FB_GITHUB_AUTH_URL: "github.com",
      FB_GITHUB_TOKEN_URL: "github.com",
      FB_GITHUB_API_URL: "api.github.com",
    },
  },
  {
    name: "discord",
    endpoints: {
      FB_DISCORD_AUTH_URL: "discord.com",
      FB_DISCORD_TOKEN_URL: "discord.com",
      FB_DISCORD_API_URL: "discord.com",
    },
  },
];

function problem(level, code, name, message) {
  return { level, code, name: name || null, message };
}

function isLocalHost(hostname) {
  const h = String(hostname || "").toLowerCase();
  return h === "localhost" || h.endsWith(".localhost") ||
    h === "127.0.0.1" || h === "::1" || h === "[::1]";
}

function parseUrl(value) {
  try { return new URL(value); } catch { return null; }
}

// env: plain object of string values (e.g. from preflight parseEnvFile
// or process.env). options: { production?: boolean }
function auditAuthConfig(env, options = {}) {
  const production = options.production === true;
  const src = env && typeof env === "object" ? env : {};
  const get = (name) => {
    const v = src[name];
    return typeof v === "string" && v.trim() !== "" ? v.trim() : null;
  };
  const problems = [];
  const add = (level, code, name, message) =>
    problems.push(problem(level, code, name, message));

  // --- dev links: action_link echoed in API responses ---
  const devLinks = get("FB_AUTH_DEV_LINKS");
  if (devLinks === "1") {
    add(production ? "fail" : "warn", "dev-links-enabled",
      "FB_AUTH_DEV_LINKS",
      "FB_AUTH_DEV_LINKS=1 echoes magic-link/recovery/confirmation " +
      "action_link values in API responses; anyone who can trigger a " +
      "signup/recover/OTP for an address receives its login link" +
      (production ? " — never enable in production" : ""));
  } else if (devLinks !== null && devLinks !== "0") {
    add("warn", "dev-links-ineffective", "FB_AUTH_DEV_LINKS",
      "FB_AUTH_DEV_LINKS is set but only the exact value 1 enables it; " +
      "this value has no effect");
  }

  // --- email confirmation ---
  const confirm = get("FB_AUTH_CONFIRM");
  if (confirm !== "1") {
    if (confirm !== null && confirm !== "0") {
      add("warn", "confirm-ineffective", "FB_AUTH_CONFIRM",
        "FB_AUTH_CONFIRM is set but only the exact value 1 requires " +
        "email confirmation; this value has no effect");
    }
    add("warn", "confirm-disabled", "FB_AUTH_CONFIRM",
      "email confirmation is not required (FB_AUTH_CONFIRM=1 enables " +
      "it); accounts can register addresses they do not own");
  }

  // --- site URL: base for verify/callback links and redirect fallback ---
  const siteRaw = get("FB_SITE_URL");
  let site = null;
  if (siteRaw === null) {
    add("warn", "site-url-unset", "FB_SITE_URL",
      "FB_SITE_URL is unset and defaults to the hosted relay domain; " +
      "confirmation/recovery/OAuth-callback links will point there " +
      "instead of this instance");
  } else {
    site = parseUrl(siteRaw);
    if (!site) {
      add("fail", "site-url-invalid", "FB_SITE_URL",
        "FB_SITE_URL is not a parseable URL; auth links built from " +
        "it will be broken");
    } else {
      if (site.protocol !== "http:" && site.protocol !== "https:") {
        add("fail", "site-url-scheme", "FB_SITE_URL",
          "FB_SITE_URL must use http or https");
      } else if (site.protocol === "http:" && !isLocalHost(site.hostname)) {
        add(production ? "fail" : "warn", "site-url-http", "FB_SITE_URL",
          "FB_SITE_URL uses plaintext http for a non-localhost host; " +
          "confirmation/recovery links and OAuth redirects travel " +
          "unencrypted");
      }
      if (site.username || site.password) {
        add("fail", "site-url-userinfo", "FB_SITE_URL",
          "FB_SITE_URL contains userinfo (user:pass@host); auth links " +
          "built from it leak those credentials to every recipient");
      }
      if (site.search || site.hash) {
        add("fail", "site-url-query", "FB_SITE_URL",
          "FB_SITE_URL contains a query string or fragment; paths " +
          "appended to it (verify/callback) will not resolve as " +
          "intended");
      } else if (site.pathname !== "" && site.pathname !== "/") {
        add("warn", "site-url-path", "FB_SITE_URL",
          "FB_SITE_URL contains a path; auth routes are appended to " +
          "it verbatim, so verify/callback URLs will include that " +
          "prefix");
      }
    }
  }

  // --- OAuth redirect allowlist: raw string-prefix matching ---
  const allowRaw = get("FB_AUTH_REDIRECT_ALLOWLIST");
  if (allowRaw !== null) {
    const entries = allowRaw.split(",").map((x) => x.trim())
      .filter(Boolean);
    entries.forEach((entry, i) => {
      const at = `FB_AUTH_REDIRECT_ALLOWLIST entry ${i + 1}`;
      if (entry.includes("*")) {
        add("fail", "redirect-wildcard", "FB_AUTH_REDIRECT_ALLOWLIST",
          `${at} contains a wildcard; matching is a raw string ` +
          "prefix, so this allows redirects far beyond the intended " +
          "origin and OAuth tokens return in the redirect fragment");
        return;
      }
      const u = parseUrl(entry);
      if (!u || (u.protocol !== "http:" && u.protocol !== "https:")) {
        add("fail", "redirect-invalid", "FB_AUTH_REDIRECT_ALLOWLIST",
          `${at} is not an http(s) URL prefix`);
        return;
      }
      if (u.username || u.password) {
        add("fail", "redirect-userinfo", "FB_AUTH_REDIRECT_ALLOWLIST",
          `${at} contains userinfo (user:pass@host); the real host ` +
          "is the part after the @");
      }
      if (u.search || u.hash) {
        add("fail", "redirect-query", "FB_AUTH_REDIRECT_ALLOWLIST",
          `${at} contains a query string or fragment and can never ` +
          "prefix-match a real redirect target safely");
      }
      if (u.protocol === "http:" && !isLocalHost(u.hostname)) {
        add(production ? "fail" : "warn", "redirect-http",
          "FB_AUTH_REDIRECT_ALLOWLIST",
          `${at} allows OAuth tokens to return over plaintext http ` +
          "to a non-localhost host");
      }
      // Prefix boundary: the runtime check is startsWith(entry), so an
      // entry that does not end at a "/" boundary also matches longer
      // hostnames (bare origin) or sibling paths.
      if (!entry.endsWith("/")) {
        if (u.pathname === "" || u.pathname === "/") {
          add("fail", "redirect-prefix-boundary",
            "FB_AUTH_REDIRECT_ALLOWLIST",
            `${at} is a bare origin with no trailing slash; prefix ` +
            "matching also accepts lookalike hosts (the same name " +
            "with a suffix domain, or userinfo@other-host), leaking " +
            "OAuth tokens from the redirect fragment — add a " +
            "trailing slash");
        } else {
          add("warn", "redirect-path-prefix",
            "FB_AUTH_REDIRECT_ALLOWLIST",
            `${at} ends mid-path; prefix matching also accepts ` +
            "sibling paths that merely start with the same text — " +
            "end it with a slash if only that subtree is intended");
        }
      }
    });
  }

  // --- OAuth providers: credentials + endpoint overrides ---
  for (const provider of PROVIDERS) {
    const P = provider.name.toUpperCase();
    const id = get(`FB_${P}_CLIENT_ID`);
    const secret = get(`FB_${P}_CLIENT_SECRET`);
    const enabled = id !== null && secret !== null;
    if ((id === null) !== (secret === null)) {
      add("warn", "oauth-half-configured", `FB_${P}_CLIENT_ID`,
        `${provider.name} OAuth has only one of FB_${P}_CLIENT_ID / ` +
        `FB_${P}_CLIENT_SECRET set; the provider is silently ` +
        "disabled until both are present");
    }
    if (secret !== null) {
      const lower = secret.toLowerCase();
      if (PLACEHOLDER_MARKERS.some((m) => lower.includes(m))) {
        add("fail", "oauth-secret-placeholder", `FB_${P}_CLIENT_SECRET`,
          `FB_${P}_CLIENT_SECRET looks like a placeholder, not a ` +
          "real provider secret");
      } else if (secret.length < 12) {
        add("warn", "oauth-secret-short", `FB_${P}_CLIENT_SECRET`,
          `FB_${P}_CLIENT_SECRET is unusually short for a provider ` +
          "secret; verify it was copied in full");
      }
    }
    for (const [varName, officialHost] of
         Object.entries(provider.endpoints)) {
      const raw = get(varName);
      if (raw === null) continue;
      const u = parseUrl(raw);
      if (!u) {
        add("fail", "oauth-endpoint-invalid", varName,
          `${varName} is not a parseable URL`);
        continue;
      }
      if (u.protocol !== "https:" && !isLocalHost(u.hostname)) {
        add(enabled ? "fail" : "warn", "oauth-endpoint-http", varName,
          `${varName} does not use https; the OAuth code` +
          (varName.includes("TOKEN") ? " and client_secret" : "") +
          " would travel in plaintext");
      }
      if (u.hostname.toLowerCase() !== officialHost) {
        add(enabled ? "fail" : "warn", "oauth-endpoint-host", varName,
          `${varName} points at a non-${provider.name} host; ` +
          "endpoint overrides exist for tests, and the token " +
          "exchange sends the auth code and client_secret there" +
          (enabled ? "" : " (provider currently disabled)"));
      }
      if (u.username || u.password) {
        add("fail", "oauth-endpoint-userinfo", varName,
          `${varName} contains userinfo (user:pass@host)`);
      }
    }
  }

  // --- passkey relying-party ID ---
  const rpId = get("FB_RP_ID");
  if (rpId !== null) {
    if (/[\s/:@?#]/.test(rpId)) {
      add("fail", "rp-id-format", "FB_RP_ID",
        "FB_RP_ID must be a bare domain (no scheme, port, path, or " +
        "userinfo); passkey ceremonies will fail with this value");
    } else {
      const rp = rpId.toLowerCase();
      if (site && site.hostname) {
        const host = site.hostname.toLowerCase();
        if (host !== rp && !host.endsWith("." + rp)) {
          add("fail", "rp-id-mismatch", "FB_RP_ID",
            "FB_RP_ID is not the FB_SITE_URL host or a parent domain " +
            "of it; browsers reject passkey ceremonies whose RP ID " +
            "does not suffix-match the origin");
        }
      }
      if (!rp.includes(".") && rp !== "localhost") {
        add("warn", "rp-id-single-label", "FB_RP_ID",
          "FB_RP_ID is a single label with no dot; that is only " +
          "valid for localhost-style development origins");
      }
    }
  }

  const summary = {
    fail: problems.filter((p) => p.level === "fail").length,
    warn: problems.filter((p) => p.level === "warn").length,
  };
  return {
    ok: summary.fail === 0,
    production,
    problems: problems.slice(0, MAX_PROBLEMS),
    truncated: problems.length > MAX_PROBLEMS,
    summary,
  };
}

function formatReport(result) {
  const lines = [
    `FrancoBase auth audit: ${result.ok ? "PASS" : "FAIL"} - ` +
      `${result.summary.fail} fail, ${result.summary.warn} warn` +
      (result.production ? " (production)" : ""),
  ];
  for (const p of result.problems) {
    lines.push(
      `  ${p.level.toUpperCase()} [${p.code}] ` +
        `${p.name ? `${p.name}: ` : ""}${p.message}`);
  }
  if (result.truncated) {
    lines.push(`  … problem list truncated at ${MAX_PROBLEMS}`);
  }
  return lines.join("\n");
}

module.exports = { auditAuthConfig, formatReport, PROVIDERS, MAX_PROBLEMS };
