#!/usr/bin/env node
// npx francobase — 60-second self-host.
// Clones the repo, generates secrets, boots Docker Compose, prints keys.
import { execSync, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const dir = process.argv[2] || "francobase";
const secret = () => randomBytes(32).toString("base64url");
function run(cmd, cwd) {
  console.log("$ " + cmd);
  execSync(cmd, { stdio: "inherit", cwd });
}
if (spawnSync("docker", ["--version"]).status !== 0) {
  console.error("Docker required: https://docs.docker.com/get-docker/");
  process.exit(1);
}
if (!existsSync(join(dir, "docker-compose.yml"))) {
  run(`git clone --depth 1 --branch v1.6.0 https://github.com/jarrenmopar-star/francobase.git ${dir}`);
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
  ].join("\n"));
  console.log("Generated secrets in " + envPath);
}
run("docker compose up --build -d", dir);
console.log("\nFrancoBase starting: http://localhost:8080/dashboard");
console.log("Health: http://localhost:8080/health");
console.log("Keys are minted at boot and shown in: docker compose logs francobase");
