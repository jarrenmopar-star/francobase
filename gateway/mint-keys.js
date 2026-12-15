"use strict";
// Mint a platform JWT (anon / service_role) from FB_JWT_SECRET.
// Usage: FB_JWT_SECRET=... node mint-keys.js anon|service_role
// Prints the JWT to stdout. Never logs the secret. Used by start.sh at
// container boot — the local .env keys are invalidated by the secret
// change, so the container mints fresh ones (1-year expiry, same as
// setup-db.js does locally).
const jwt = require("./lib/jwt");
const role = process.argv[2];
if (!["anon", "service_role"].includes(role)) {
  console.error("usage: mint-keys.js anon|service_role");
  process.exit(1);
}
const secret = process.env.FB_JWT_SECRET;
if (!secret || secret.length < 32) {
  console.error("FB_JWT_SECRET missing or too short");
  process.exit(1);
}
console.log(jwt.sign({ role, iss: "francobase" }, secret, 365 * 24 * 3600));
