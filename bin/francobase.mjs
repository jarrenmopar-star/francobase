#!/usr/bin/env node
// npx francobase — 60-second self-host.
// Clones the repo, generates secrets, boots Docker Compose, prints keys.
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2] || "francobase";
if (!/^[A-Za-z0-9._-]+$/.test(dir) || dir === "." || dir === "..") {
  console.error("Install directory must be a plain folder name (letters, digits, . _ -).");
  process.exit(1);
}
const secret = () => randomBytes(32).toString("base64url");
function run(cmd, args, cwd) {
  console.log("$ " + [cmd, ...args].join(" "));
  const r = spawnSync(cmd, args, { stdio: "inherit", cwd });
  if (r.status !== 0) {
    console.error(cmd + " failed" + (r.error ? ": " + r.error.message : " (exit " + r.status + ")"));
    process.exit(r.status || 1);
  }
}
if (spawnSync("docker", ["--version"]).status !== 0) {
  console.error("Docker required: https://docs.docker.com/get-docker/");
  process.exit(1);
}
if (!existsSync(join(dir, "docker-compose.yml"))) {
  run("git", ["clone", "--depth", "1", "--branch", "v1.7.0",
              "https://github.com/jarrenmopar-star/francobase.git", dir]);
}
const envPath = join(dir, ".env");
if (!existsSync(envPath)) {
  writeFileSync(envPath, [
    "FB_JWT_SECRET=" + secret(),
    "FB_PG_SUPER_PASSWORD=" + secret(),
    "FB_APP_DB_PASSWORD=" + secret(),
    "FB_REPL_PASSWORD=" + secret(),
    "FB_AUTHENTICATOR_PASSWORD=" + secret(),
    "",
  ].join("\n"), { mode: 0o600 });
  console.log("Generated secrets in " + envPath + " (mode 600)");
}
run("docker", ["compose", "up", "--build", "-d"], dir);

// Do not claim success until the gateway actually answers /health.
let healthy = false;
for (let i = 0; i < 30 && !healthy; i++) {
  try {
    const res = await fetch("http://localhost:8080/health");
    healthy = res.ok;
  } catch { /* not up yet */ }
  if (!healthy) await new Promise((r) => setTimeout(r, 2000));
}
if (healthy) {
  console.log("\nFrancoBase is up: http://localhost:8080/dashboard");
  console.log("Health: http://localhost:8080/health");
} else {
  console.log("\nFrancoBase containers started but /health did not answer within 60s.");
  console.log("Check: docker compose -f " + join(dir, "docker-compose.yml") + " logs francobase");
}
console.log("Keys are minted at boot and shown in: docker compose logs francobase");
